package fail2banlint;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Reads a fail2ban jail file (jail.local, jail.d/*.local) the way Python's
 * ConfigParser does, keeping the line number of every setting.
 */
public final class JailFile {

    /** One "key = value" line. Continuation lines are joined onto the value. */
    public record Setting(String file, String section, String key, String value, int line) {}

    /** A line that stops fail2ban from reading the file. */
    public record Problem(String file, int line, String rule, String message, String fix) {}

    public final String name;
    public final List<Setting> settings = new ArrayList<>();
    public final List<Problem> problems = new ArrayList<>();
    /** Section name -> line of its header, in file order. */
    public final java.util.LinkedHashMap<String, Integer> sections = new java.util.LinkedHashMap<>();

    private JailFile(String name) {
        this.name = name;
    }

    public static JailFile parse(String name, String text) {
        JailFile f = new JailFile(name);
        if (text.startsWith("\uFEFF")) {
            f.problems.add(new Problem(name, 1, "syntax", "the file starts with an invisible byte-order mark, "
                    + "which some Windows editors add; fail2ban will not start with this file",
                    "save it again as plain UTF-8, without BOM"));
            text = text.substring(1);
        }
        String section = null;
        // Index of the setting that deeper-indented lines continue, or -1 if none.
        int last = -1;
        int keyIndent = 0;
        String[] lines = text.split("\r?\n", -1);
        for (int i = 0; i < lines.length; i++) {
            int lineNo = i + 1;
            String raw = lines[i];
            // ConfigParser checks comment prefixes after stripping, so an indented
            // '# note' is a comment too, not part of the value above it.
            if (raw.strip().startsWith("#") || raw.strip().startsWith(";")) continue;
            String line = stripInlineComment(raw).strip();
            if (line.isEmpty()) continue;

            // A line continues the value above only when it is indented deeper than that
            // setting's own line, so a whole section may be indented evenly.
            int indent = 0;
            while (Character.isWhitespace(raw.charAt(indent))) indent++;
            if (last >= 0 && indent > keyIndent) {
                Setting s = f.settings.get(last);
                f.settings.set(last, new Setting(s.file(), s.section(), s.key(),
                        s.value() + "\n" + line, s.line()));
                continue;
            }
            keyIndent = indent;
            last = -1;

            // Like ConfigParser, take everything up to the last ']' and ignore what follows.
            int close = line.lastIndexOf(']');
            if (line.startsWith("[") && close > 1) {
                section = line.substring(1, close);
                // A repeated section makes fail2ban refuse the whole file. [DEFAULT] is
                // the exception: ConfigParser lets it appear again.
                Integer first = f.sections.putIfAbsent(section, lineNo);
                if (first != null && !section.equals("DEFAULT")) {
                    f.problems.add(new Problem(name, lineNo, "duplicate",
                            "section [" + section + "] already started on line " + first
                                    + "; fail2ban will not start with this file",
                            "move these settings under the [" + section + "] on line " + first));
                }
                continue;
            }

            if (section == null) {
                f.problems.add(new Problem(name, lineNo, "syntax",
                        "text before any [section]; fail2ban will not start with this file",
                        "put it under a section, for example [DEFAULT]"));
                continue;
            }
            int eq = firstDelimiter(line);
            if (eq <= 0) {
                f.problems.add(new Problem(name, lineNo, "syntax",
                        "not a [section] or 'key = value' line; fail2ban will not start with this file",
                        "write it as key = value, or put # in front to turn it into a comment"));
                continue;
            }
            // ConfigParser lowercases option names, so 'Enabled' and 'enabled' are the same key.
            String key = line.substring(0, eq).strip().toLowerCase(Locale.ROOT);
            String value = line.substring(eq + 1).strip();
            for (Setting s : f.settings) {
                if (s.section().equals(section) && s.key().equals(key)) {
                    f.problems.add(new Problem(name, lineNo, "duplicate",
                            "'" + key + "' is already set in [" + section + "] on line " + s.line()
                                    + "; fail2ban will not start with this file",
                            "delete line " + s.line() + " or line " + lineNo));
                    break;
                }
            }
            f.settings.add(new Setting(name, section, key, value, lineNo));
            last = f.settings.size() - 1;
        }
        return f;
    }

    /** ConfigParser accepts both '=' and ':' as the delimiter; the first one wins. */
    private static int firstDelimiter(String line) {
        int eq = line.indexOf('=');
        int colon = line.indexOf(':');
        if (eq < 0) return colon;
        if (colon < 0) return eq;
        return Math.min(eq, colon);
    }

    /**
     * fail2ban only allows ';' as an inline comment, and only after whitespace.
     * A '#' later in the line stays part of the value (Rules warns about that).
     */
    static String stripInlineComment(String line) {
        for (int i = 1; i < line.length(); i++) {
            if (line.charAt(i) == ';' && Character.isWhitespace(line.charAt(i - 1))) {
                return line.substring(0, i);
            }
        }
        return line;
    }
}
