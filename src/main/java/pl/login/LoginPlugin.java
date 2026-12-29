package pl.login;

import com.google.inject.Inject;
import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.command.SimpleCommand;
import com.velocitypowered.api.event.EventTask;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.command.CommandExecuteEvent;
import com.velocitypowered.api.event.connection.DisconnectEvent;
import com.velocitypowered.api.event.connection.PostLoginEvent;
import com.velocitypowered.api.event.connection.PreLoginEvent;
import com.velocitypowered.api.event.player.PlayerChatEvent;
import com.velocitypowered.api.event.player.ServerPreConnectEvent;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.plugin.Plugin;
import com.velocitypowered.api.plugin.annotation.DataDirectory;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ProxyServer;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

@Plugin(id = "loginplugin", name = "LoginPlugin", version = "1.0")
public class LoginPlugin {
    // nazwa serwera lobby z velocity.toml
    private static final String LOBBY = "lobby";
    private static final int TIMEOUT_SECONDS = 60;
    private static final int MAX_ATTEMPTS = 3;

    private final ProxyServer proxy;
    private final Path dir;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private final Properties accounts = new Properties(); // nick (małe litery) -> Nick:sól:hash
    private final Set<Player> authed = ConcurrentHashMap.newKeySet();
    private final Map<Player, Integer> attempts = new ConcurrentHashMap<>();
    private final Map<String, Cached> premiumCache = new ConcurrentHashMap<>();

    private record Cached(boolean premium, long until) {}

    @Inject
    public LoginPlugin(ProxyServer proxy, @DataDirectory Path dir) {
        this.proxy = proxy;
        this.dir = dir;
    }

    @Subscribe
    public void onInit(ProxyInitializeEvent e) throws IOException {
        Files.createDirectories(dir);
        Path file = dir.resolve("accounts.properties");
        if (Files.exists(file)) {
            try (InputStream in = Files.newInputStream(file)) {
                accounts.load(in);
            }
        }
        var commands = proxy.getCommandManager();
        commands.register(commands.metaBuilder("login").aliases("l").plugin(this).build(), command(false));
        commands.register(commands.metaBuilder("register").aliases("reg").plugin(this).build(), command(true));
    }

    // ===== PREMIUM / NON-PREMIUM =====

    @Subscribe
    public EventTask onPreLogin(PreLoginEvent e) {
        return EventTask.async(() -> {
            if (!e.getResult().isAllowed()) return;
            String name = e.getUsername();
            if (!name.matches("[A-Za-z0-9_]{3,16}")) {
                deny(e, "Niedozwolony nick.");
                return;
            }
            try {
                if (isPremium(name)) {
                    // Mojang sprawdzi, czy gracz naprawdę ma to konto
                    e.setResult(PreLoginEvent.PreLoginComponentResult.forceOnlineMode());
                    return;
                }
                String saved = account(name);
                if (saved != null && !saved.split(":")[0].equals(name)) {
                    deny(e, "Wpisz nick dokładnie tak: " + saved.split(":")[0]);
                    return;
                }
                e.setResult(PreLoginEvent.PreLoginComponentResult.forceOfflineMode());
            } catch (IOException ex) {
                // bez odpowiedzi od Mojang nie wpuszczamy nikogo
                deny(e, "Nie można sprawdzić konta. Spróbuj za chwilę.");
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                deny(e, "Spróbuj ponownie.");
            }
        });
    }

    private void deny(PreLoginEvent e, String msg) {
        e.setResult(PreLoginEvent.PreLoginComponentResult.denied(Component.text(msg, NamedTextColor.RED)));
    }

    private boolean isPremium(String name) throws IOException, InterruptedException {
        String key = name.toLowerCase(Locale.ROOT);
        Cached c = premiumCache.get(key);
        if (c != null && c.until() > System.currentTimeMillis()) return c.premium();

        HttpRequest req = HttpRequest.newBuilder(URI.create("https://api.mojang.com/users/profiles/minecraft/" + name))
                .timeout(Duration.ofSeconds(5)).build();
        int code = http.send(req, HttpResponse.BodyHandlers.discarding()).statusCode();
        if (code != 200 && code != 204 && code != 404) throw new IOException("Mojang API: " + code);

        boolean premium = code == 200;
        premiumCache.put(key, new Cached(premium, System.currentTimeMillis() + 600_000));
        return premium;
    }

    // ===== BLOKADY PRZED ZALOGOWANIEM =====

    @Subscribe
    public void onPostLogin(PostLoginEvent e) {
        Player p = e.getPlayer();
        if (p.isOnlineMode()) {
            authed.add(p); // premium loguje się automatycznie
            return;
        }
        proxy.getScheduler().buildTask(this, () -> {
            if (p.isActive() && !authed.contains(p)) {
                p.disconnect(Component.text("Czas na logowanie minął.", NamedTextColor.RED));
            }
        }).delay(TIMEOUT_SECONDS, TimeUnit.SECONDS).schedule();
    }

    @Subscribe
    public void onServerConnect(ServerPreConnectEvent e) {
        Player p = e.getPlayer();
        if (authed.contains(p)) return;

        String target = e.getResult().getServer().map(s -> s.getServerInfo().getName()).orElse("");
        if (p.getCurrentServer().isEmpty()) {
            // pierwsze wejście: zawsze na lobby
            proxy.getServer(LOBBY).ifPresentOrElse(
                    lobby -> {
                        e.setResult(ServerPreConnectEvent.ServerResult.allowed(lobby));
                        prompt(p);
                    },
                    () -> e.setResult(ServerPreConnectEvent.ServerResult.denied()));
        } else if (!target.equals(LOBBY)) {
            e.setResult(ServerPreConnectEvent.ServerResult.denied());
            prompt(p);
        }
    }

    @Subscribe
    public void onChat(PlayerChatEvent e) {
        if (!authed.contains(e.getPlayer())) {
            e.setResult(PlayerChatEvent.ChatResult.denied());
            prompt(e.getPlayer());
        }
    }

    @Subscribe
    public void onCommand(CommandExecuteEvent e) {
        if (!(e.getCommandSource() instanceof Player p) || authed.contains(p)) return;
        String cmd = e.getCommand().split(" ")[0].toLowerCase(Locale.ROOT);
        if (!List.of("login", "l", "register", "reg").contains(cmd)) {
            e.setResult(CommandExecuteEvent.CommandResult.denied());
            prompt(p);
        }
    }

    @Subscribe
    public void onQuit(DisconnectEvent e) {
        authed.remove(e.getPlayer());
        attempts.remove(e.getPlayer());
    }

    // ===== KOMENDY =====

    private SimpleCommand command(boolean register) {
        return invocation -> {
            CommandSource source = invocation.source();
            if (!(source instanceof Player p)) return;
            if (authed.contains(p)) {
                msg(p, "Jesteś już zalogowany.", NamedTextColor.YELLOW);
                return;
            }
            String[] args = invocation.arguments();
            if (register) register(p, args);
            else login(p, args);
        };
    }

    private void register(Player p, String[] args) {
        if (args.length != 2 || !args[0].equals(args[1])) {
            msg(p, "Użyj: /register <hasło> <hasło>", NamedTextColor.RED);
            return;
        }
        if (args[0].length() < 6) {
            msg(p, "Hasło musi mieć minimum 6 znaków.", NamedTextColor.RED);
            return;
        }
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        String value = p.getUsername() + ":" + Base64.getEncoder().encodeToString(salt)
                + ":" + Base64.getEncoder().encodeToString(hash(args[0], salt));

        synchronized (accounts) {
            String key = p.getUsername().toLowerCase(Locale.ROOT);
            if (accounts.containsKey(key)) {
                msg(p, "To konto już istnieje. Użyj /login <hasło>", NamedTextColor.RED);
                return;
            }
            accounts.setProperty(key, value);
            try {
                Path tmp = dir.resolve("accounts.tmp");
                try (OutputStream out = Files.newOutputStream(tmp)) {
                    accounts.store(out, null);
                }
                Files.move(tmp, dir.resolve("accounts.properties"), StandardCopyOption.REPLACE_EXISTING);
            } catch (IOException ex) {
                accounts.remove(key);
                msg(p, "Błąd zapisu, zgłoś to administracji.", NamedTextColor.RED);
                return;
            }
        }
        authed.add(p);
        msg(p, "Zarejestrowano i zalogowano!", NamedTextColor.GREEN);
    }

    private void login(Player p, String[] args) {
        String saved = account(p.getUsername());
        if (saved == null) {
            msg(p, "Najpierw: /register <hasło> <hasło>", NamedTextColor.RED);
            return;
        }
        if (args.length != 1) {
            msg(p, "Użyj: /login <hasło>", NamedTextColor.RED);
            return;
        }
        String[] parts = saved.split(":");
        byte[] salt = Base64.getDecoder().decode(parts[1]);
        if (MessageDigest.isEqual(hash(args[0], salt), Base64.getDecoder().decode(parts[2]))) {
            authed.add(p);
            attempts.remove(p);
            msg(p, "Zalogowano!", NamedTextColor.GREEN);
        } else if (attempts.merge(p, 1, Integer::sum) >= MAX_ATTEMPTS) {
            p.disconnect(Component.text("Za dużo błędnych haseł.", NamedTextColor.RED));
        } else {
            msg(p, "Złe hasło.", NamedTextColor.RED);
        }
    }

    private String account(String name) {
        return accounts.getProperty(name.toLowerCase(Locale.ROOT));
    }

    private static byte[] hash(String password, byte[] salt) {
        try {
            PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 210_000, 256);
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private void prompt(Player p) {
        msg(p, account(p.getUsername()) == null
                ? "Zarejestruj się: /register <hasło> <hasło>"
                : "Zaloguj się: /login <hasło>", NamedTextColor.YELLOW);
    }

    private void msg(Player p, String text, NamedTextColor color) {
        p.sendMessage(Component.text(text, color));
    }
}
