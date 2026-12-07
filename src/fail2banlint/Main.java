package fail2banlint;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import fail2banlint.Rules.Finding;
import fail2banlint.Rules.Severity;

/** Command line: read one or more jail files (or stdin) and print findings. */
public final class Main {

    // Jail files are a few KB. The cap stops a wrong path (a log, a disk image)
    // from being read into memory whole.
    private static final long MAX_BYTES = 5L * 1024 * 1024;

    private static final String USAGE = """
            usage: java -jar fail2banlint.jar <jail.local> [more files...]
              Reads fail2ban jail files ('-' = standard input) and flags risky or broken settings.
              Give files in the order fail2ban reads them (jail.conf, jail.d/*.conf, jail.local,
              jail.d/*.local) so [DEFAULT] values carry over the same way.
              Exit code: 0 nothing found, 1 findings, 2 could not read a file.""";

    public static void main(String[] args) {
        System.exit(run(args));
    }

    static int run(String[] args) {
        if (args.length == 0 || args[0].equals("-h") || args[0].equals("--help")) {
            System.err.println(USAGE);
            return 2;
        }
        List<JailFile> files = new ArrayList<>();
        for (String arg : args) {
            try {
                String text = arg.equals("-") ? readStdin() : readFile(Path.of(arg));
                files.add(JailFile.parse(arg, text));
            } catch (IOException | IllegalArgumentException e) {
                System.err.println("fail2banlint: " + e.getMessage());
                return 2;
            }
        }

        List<Finding> findings = Rules.check(files);
        boolean many = files.size() > 1;
        for (Finding f : findings) {
            String where = many ? f.file() + ":" + f.line() : String.valueOf(f.line());
            System.out.printf("%5s  %-6s  %-15s  %s%n", where, f.severity(), f.rule(), f.message());
        }
        long high = findings.stream().filter(f -> f.severity() == Severity.HIGH).count();
        long medium = findings.stream().filter(f -> f.severity() == Severity.MEDIUM).count();
        long low = findings.size() - high - medium;
        System.out.printf("%n%d findings: %d high, %d medium, %d low%n", findings.size(), high, medium, low);
        return findings.isEmpty() ? 0 : 1;
    }

    private static String readFile(Path p) throws IOException {
        if (!Files.isRegularFile(p)) throw new IOException("not a file: " + p);
        if (Files.size(p) > MAX_BYTES) throw new IOException("file is over 5 MB, not a jail file? " + p);
        return Files.readString(p, StandardCharsets.UTF_8);
    }

    private static String readStdin() throws IOException {
        byte[] data = System.in.readNBytes((int) MAX_BYTES + 1);
        if (data.length > MAX_BYTES) throw new IOException("input is over 5 MB");
        return new String(data, StandardCharsets.UTF_8);
    }
}
