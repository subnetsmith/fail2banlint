package fail2banlint;

import java.io.Console;
import java.io.IOException;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;

import fail2banlint.Rules.Finding;
import fail2banlint.Rules.Severity;

/** Command line: read a fail2ban folder, single jail files or stdin, and print findings. */
public final class Main {

    // Jail files are a few KB. The cap stops a wrong path (a log, a disk image)
    // from being read into memory whole.
    private static final long MAX_BYTES = 5L * 1024 * 1024;

    // Where the packages and the two common Docker images keep the config, then the current folder.
    private static final List<String> PLACES = List.of("/etc/fail2ban", "/config/fail2ban", "/data", ".");

    private static final String USAGE = """
            usage: java -jar fail2banlint.jar [--json] [folder | jail files...]
              Checks fail2ban jail settings and prints the fix for each problem. It changes nothing.
              No argument: looks in /etc/fail2ban, /config/fail2ban, /data and the current folder.
              A folder is read like fail2ban does: jail.conf, jail.d/*.conf, jail.local, jail.d/*.local.
              Give single files in that same order; '-' reads standard input.
              Exit code: 0 nothing found, 1 findings, 2 could not read the files.""";

    public static void main(String[] args) {
        System.exit(run(args));
    }

    static int run(String[] args) {
        boolean json = false;
        List<String> paths = new ArrayList<>();
        for (String arg : args) {
            if (arg.equals("-h") || arg.equals("--help")) {
                System.out.println(USAGE);
                return 0;
            } else if (arg.equals("--json")) {
                json = true;
            } else if (arg.startsWith("--")) {
                return fail("unknown option " + arg + "\n" + USAGE);
            } else {
                paths.add(arg);
            }
        }

        if (paths.isEmpty()) {
            for (String place : PLACES) {
                if (looksLikeConfig(Path.of(place))) {
                    paths.add(place);
                    break;
                }
            }
            if (paths.isEmpty()) {
                return fail("found no jail.conf, jail.local or jail.d in " + String.join(", ", PLACES)
                        + "\ntry: java -jar fail2banlint.jar path/to/jail.local");
            }
        }

        List<JailFile> files = new ArrayList<>();
        Set<String> filters = null;
        try {
            if (paths.size() == 1 && !paths.get(0).equals("-") && Files.isDirectory(Path.of(paths.get(0)))) {
                Path dir = Path.of(paths.get(0));
                for (Path p : jailFiles(dir)) files.add(JailFile.parse(show(p), readFile(p)));
                if (files.isEmpty()) return fail("no jail.conf, jail.local or jail.d in " + dir);
                // Without jail.conf and filter.d this is only part of a config, so "missing" proves nothing.
                if (Files.isRegularFile(dir.resolve("jail.conf")) && Files.isDirectory(dir.resolve("filter.d"))) {
                    filters = filterNames(dir.resolve("filter.d"));
                }
            } else {
                for (String p : paths) {
                    files.add(JailFile.parse(p, p.equals("-") ? readStdin() : readFile(Path.of(p))));
                }
            }
        } catch (IOException | IllegalArgumentException e) {
            return fail(e.getMessage());
        }

        List<Finding> findings = Rules.check(files, filters);
        System.out.print(json ? json(files, findings) : text(files, findings, useColour()));
        return findings.isEmpty() ? 0 : 1;
    }

    private static int fail(String message) {
        System.err.println("fail2banlint: " + message);
        return 2;
    }

    // ---- reading ----

    private static boolean looksLikeConfig(Path dir) {
        return Files.exists(dir.resolve("jail.conf")) || Files.exists(dir.resolve("jail.local"))
                || Files.isDirectory(dir.resolve("jail.d"));
    }

    /** The jail files of a config folder in the order fail2ban reads them; later ones win. */
    static List<Path> jailFiles(Path dir) throws IOException {
        List<Path> out = new ArrayList<>();
        for (String end : List.of(".conf", ".local")) {
            Path main = dir.resolve("jail" + end);
            if (Files.exists(main)) out.add(main);
            out.addAll(list(dir.resolve("jail.d"), end));
        }
        return out;
    }

    private static Set<String> filterNames(Path dir) throws IOException {
        Set<String> names = new TreeSet<>();
        for (String end : List.of(".conf", ".local")) {
            for (Path p : list(dir, end)) {
                String name = p.getFileName().toString();
                names.add(name.substring(0, name.length() - end.length()));
            }
        }
        return names;
    }

    private static List<Path> list(Path dir, String end) throws IOException {
        Set<Path> found = new TreeSet<>();
        if (Files.isDirectory(dir)) {
            // Like Python's glob, "*" does not match hidden files.
            try (DirectoryStream<Path> s = Files.newDirectoryStream(dir, p -> {
                String name = p.getFileName().toString();
                return name.endsWith(end) && !name.startsWith(".");
            })) {
                s.forEach(found::add);
            }
        }
        return List.copyOf(found);
    }

    private static String show(Path p) {
        return p.normalize().toString().replace('\\', '/');
    }

    private static String readFile(Path p) throws IOException {
        if (!Files.isRegularFile(p)) throw new IOException("not a file: " + p);
        if (!Files.isReadable(p)) throw new IOException("no permission to read " + p + " (try sudo)");
        if (Files.size(p) > MAX_BYTES) throw new IOException("file is over 5 MB, not a jail file? " + p);
        try {
            return Files.readString(p, StandardCharsets.UTF_8);
        } catch (CharacterCodingException e) {
            throw new IOException("not UTF-8 text, and fail2ban cannot read it either: " + p);
        }
    }

    private static String readStdin() throws IOException {
        byte[] data = System.in.readNBytes((int) MAX_BYTES + 1);
        if (data.length > MAX_BYTES) throw new IOException("input is over 5 MB");
        return new String(data, StandardCharsets.UTF_8);
    }

    // ---- printing ----

    static String text(List<JailFile> files, List<Finding> findings, boolean colour) {
        StringBuilder b = new StringBuilder();
        String shown = null;
        for (Finding f : findings) {
            if (!f.file().equals(shown)) b.append(shown == null ? "" : "\n").append(clean(f.file())).append('\n');
            shown = f.file();
            String where = f.line() == 0 ? "-" : String.valueOf(f.line());
            String sev = String.format("%-6s", f.severity());
            b.append(String.format("%5s  %s  %s [%s]\n", where, colour ? paint(f.severity(), sev) : sev,
                    clean(f.message()), f.rule()));
            b.append("               fix: ").append(clean(f.fix())).append('\n');
        }
        if (!findings.isEmpty()) b.append('\n');
        b.append(String.format("read %d file(s): %s\n", files.size(),
                clean(String.join(", ", files.stream().map(f -> f.name).toList()))));
        b.append(String.format("%d finding(s): %d high, %d medium, %d low\n", findings.size(),
                count(findings, Severity.HIGH), count(findings, Severity.MEDIUM), count(findings, Severity.LOW)));
        return b.toString();
    }

    private static long count(List<Finding> findings, Severity s) {
        return findings.stream().filter(f -> f.severity() == s).count();
    }

    private static String paint(Severity s, String text) {
        String code = switch (s) {
            case HIGH -> "1;31";
            case MEDIUM -> "1;33";
            case LOW -> "1;34";
        };
        return "\u001b[" + code + "m" + text + "\u001b[0m";
    }

    /** Colour only when a person is looking, never in a pipe or with NO_COLOR set. */
    private static boolean useColour() {
        String no = System.getenv("NO_COLOR");
        Console c = System.console();
        if (c == null || (no != null && !no.isEmpty())) return false;
        try {
            // Since Java 22 a console exists even in a pipe, and isTerminal() tells them apart.
            // Older versions do not have the method: there, having a console is the answer.
            return (Boolean) Console.class.getMethod("isTerminal").invoke(c);
        } catch (ReflectiveOperationException e) {
            return true;
        }
    }

    /** Text from the file on one line, without control codes that could change the terminal. */
    static String clean(String s) {
        return s.replaceAll("\\s*\n\\s*", " ").replaceAll("\\p{Cntrl}", "?");
    }

    static String json(List<JailFile> files, List<Finding> findings) {
        List<String> names = files.stream().map(f -> quote(f.name)).toList();
        List<String> items = findings.stream().map(f -> "{\"file\":" + quote(f.file()) + ",\"line\":" + f.line()
                + ",\"severity\":" + quote(f.severity().name().toLowerCase(Locale.ROOT)) + ",\"rule\":" + quote(f.rule())
                + ",\"message\":" + quote(f.message()) + ",\"fix\":" + quote(f.fix()) + "}").toList();
        return "{\"files\":[" + String.join(",", names) + "],\"findings\":[" + String.join(",", items) + "]}\n";
    }

    private static String quote(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 0x20 || c > 0x7e) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.append('"').toString();
    }
}
