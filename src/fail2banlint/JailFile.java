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

    /** A line fail2ban would refuse to read. */
    public record Problem(String file, int line, String rule, String message) {}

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
        String section = null;
        // Index of the setting that indented lines continue, or -1 if none.
        int last = -1;
        String[] lines = text.split("\r?\n", -1);
        for (int i = 0; i < lines.length; i++) {
            int lineNo = i + 1;
            String raw = lines[i];
            String trimmed = raw.strip();
            // ConfigParser checks comment prefixes after stripping, so an indented
            // '# note' is a comment too, not part of the value above it.
            if (trimmed.isEmpty() || trimmed.startsWith("#") || trimmed.startsWith(";")) continue;

            boolean indented = Character.isWhitespace(raw.charAt(0));
            if (indented && last >= 0) {
                Setting s = f.settings.get(last);
                f.settings.set(last, new Setting(s.file(), s.section(), s.key(),
                        s.value() + "\n" + stripInlineComment(trimmed), s.line()));
                continue;
            }

            if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
                section = trimmed.substring(1, trimmed.length() - 1);
                // ConfigParser is strict by default: a repeated section makes
                // fail2ban fail to load the whole file.
                if (f.sections.containsKey(section)) {
                    f.problems.add(new Problem(name, lineNo, "duplicate",
                            "section [" + section + "] already started on line " + f.sections.get(section)
                                    + "; fail2ban refuses to load this file"));
                } else {
                    f.sections.put(section, lineNo);
                }
                last = -1;
                continue;
            }

            int eq = firstDelimiter(trimmed);
            if (eq <= 0) {
                f.problems.add(new Problem(name, lineNo, "syntax",
                        "not a [section] or 'key = value' line; fail2ban refuses to load this file"));
                last = -1;
                continue;
            }
            if (section == null) {
                f.problems.add(new Problem(name, lineNo, "syntax",
                        "setting before any [section]; fail2ban refuses to load this file"));
                last = -1;
                continue;
            }
            // ConfigParser lowercases option names, so 'Enabled' and 'enabled' are the same key.
            String key = trimmed.substring(0, eq).strip().toLowerCase(Locale.ROOT);
            String value = stripInlineComment(trimmed.substring(eq + 1).strip());
            for (Setting s : f.settings) {
                if (s.section().equals(section) && s.key().equals(key)) {
                    f.problems.add(new Problem(name, lineNo, "duplicate",
                            "'" + key + "' is already set in [" + section + "] on line " + s.line()
                                    + "; fail2ban refuses to load this file"));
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
    static String stripInlineComment(String value) {
        for (int i = 1; i < value.length(); i++) {
            if (value.charAt(i) == ';' && Character.isWhitespace(value.charAt(i - 1))) {
                return value.substring(0, i).strip();
            }
        }
        return value;
    }
}
