package fail2banlint;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import fail2banlint.JailFile.Setting;

/** The checks. Each one is a mistake that fail2ban accepts quietly or that stops it starting. */
public final class Rules {

    public enum Severity { HIGH, MEDIUM, LOW }

    public record Finding(String file, int line, Severity severity, String rule, String message) {}

    // Options fail2ban's jail reader knows (client/jailreader.py and filterreader.py),
    // plus the common action helpers from jail.conf. Used only to spot typos:
    // users may define their own keys for %(name)s substitution, so an unknown key
    // is fine unless it is one or two letters away from a real one.
    static final Set<String> KNOWN = Set.of(
            "enabled", "backend", "maxretry", "maxmatches", "findtime", "bantime",
            "bantime.increment", "bantime.factor", "bantime.formula", "bantime.multipliers",
            "bantime.maxtime", "bantime.rndtime", "bantime.overalljails",
            "ignorecommand", "ignoreself", "ignoreip", "ignorecache", "filter",
            "logtimezone", "logencoding", "logpath", "skip_if_nologs", "systemd_if_nologs",
            "action", "usedns", "prefregex", "ignoreregex", "failregex", "maxlines",
            "datepattern", "journalmatch", "port", "protocol", "chain", "banaction",
            "banaction_allports", "destemail", "sender", "sendername", "mta", "mode");

    static final Set<String> BOOL_KEYS = Set.of("enabled", "ignoreself", "bantime.increment",
            "bantime.overalljails", "skip_if_nologs", "systemd_if_nologs");
    static final Set<String> INT_KEYS = Set.of("maxretry", "maxmatches", "maxlines");
    static final Set<String> TIME_KEYS = Set.of("bantime", "findtime", "bantime.maxtime", "bantime.rndtime");

    // fail2ban's built-in values when nothing sets them (jail.conf ships the same).
    static final long DEFAULT_MAXRETRY = 5;
    static final long DEFAULT_FINDTIME = 600;
    // Above this many failed tries a day without a ban, a slow guesser gets real work done.
    static final long MAX_GUESSES_PER_DAY = 1000;

    public static List<Finding> check(List<JailFile> files) {
        List<Finding> out = new ArrayList<>();
        List<Setting> all = new ArrayList<>();
        for (JailFile f : files) {
            for (JailFile.Problem p : f.problems) {
                out.add(new Finding(p.file(), p.line(), Severity.HIGH, p.rule(), p.message()));
            }
            all.addAll(f.settings);
        }
        for (Setting s : all) checkSetting(s, out);
        checkSlowGuessing(all, out);
        out.sort(Comparator.comparingInt((Finding f) -> files.stream().map(j -> j.name).toList().indexOf(f.file()))
                .thenComparingInt(Finding::line));
        return out;
    }

    private static void checkSetting(Setting s, List<Finding> out) {
        String key = s.key();
        String v = s.value();

        if (!KNOWN.contains(key) && !key.startsWith("action_")) {
            String near = nearest(key);
            if (near != null) add(out, s, Severity.MEDIUM, "typo-key",
                    "'" + key + "' is not a fail2ban option; did you mean '" + near + "'? It is ignored as written");
        }

        // Values built with %(name)s or <tag> are filled in by fail2ban later; skip them.
        if (v.contains("%(") || v.contains("<")) return;

        // fail2ban's only inline comment is ';'. A '#' after a value stays in the value.
        boolean hash = v.matches("(?s).*\\s#.*");
        if (hash) {
            Severity sev = BOOL_KEYS.contains(key) ? Severity.HIGH : Severity.MEDIUM;
            String effect = BOOL_KEYS.contains(key) ? "so '" + key + "' reads as false" : "so it becomes part of the value";
            add(out, s, sev, "hash-comment", "'#' is not a comment after a value in fail2ban, " + effect
                    + "; use ';' or put the comment on its own line");
            v = v.substring(0, v.indexOf('#')).strip(); // check the rest as the user meant it
        }

        if (BOOL_KEYS.contains(key) && !hash && parseBool(v) == null) {
            add(out, s, Severity.HIGH, "bad-value", "'" + v + "' is not true/false/yes/no/on/off/1/0, "
                    + "so fail2ban reads '" + key + "' as false");
        }
        if (INT_KEYS.contains(key) && !v.matches("-?\\d+")) {
            add(out, s, Severity.HIGH, "bad-value", "'" + key + " = " + v + "' is not a whole number; the jail will not start");
        }
        Long secs = null;
        if (TIME_KEYS.contains(key)) {
            secs = parseTime(v);
            if (secs == null) add(out, s, Severity.HIGH, "bad-value",
                    "'" + v + "' is not a time fail2ban understands (try 600, 10m, 1h, 1d); the jail will not start");
        }

        if (key.equals("enabled") && s.section().equals("DEFAULT") && Boolean.TRUE.equals(parseBool(v))) {
            add(out, s, Severity.MEDIUM, "default-enabled", "enabled = true in [DEFAULT] turns on every jail in "
                    + "jail.conf, and fail2ban stops when one has no log file; enable jails one by one");
        }
        if (key.equals("bantime") && secs != null && secs >= 0 && secs < 300) {
            add(out, s, Severity.MEDIUM, "bantime-short", "a ban of " + secs + "s barely slows a password-guessing "
                    + "script; use 10m or more, or turn on bantime.increment");
        }
        if (key.equals("ignoreip")) checkIgnoreIp(s, v, out);
    }

    private static void checkIgnoreIp(Setting s, String v, List<Finding> out) {
        // fail2ban splits ignoreip on spaces, commas and new lines (helpers.splitwords).
        for (String entry : v.split("[\\s,]+")) {
            if (entry.isEmpty() || entry.startsWith("file:")) continue;
            Net net = Net.parse(entry);
            if (net == null) {
                // Only complain about things that look like an address; others are host names.
                if (entry.matches("[0-9a-fA-F.:/*\\[\\]-]+") && entry.matches(".*[.:].*")) {
                    add(out, s, Severity.MEDIUM, "ignoreip-bad", "'" + entry + "' is not a valid address or "
                            + "CIDR range, so fail2ban treats it as a host name and it never matches");
                }
                continue;
            }
            if (net.isWide()) {
                add(out, s, Severity.HIGH, "ignoreip-wide", "'" + entry + "' covers " + net.describeSize()
                        + "; every address in it can guess passwords forever");
            }
        }
    }

    /**
     * An attacker who stays one try under maxretry in every findtime window is never banned.
     * Checked once where the numbers are set ([DEFAULT] or a jail), using [DEFAULT] for the
     * missing one, so jails that just inherit are not reported again.
     */
    private static void checkSlowGuessing(List<Setting> all, List<Finding> out) {
        java.util.Map<String, List<Setting>> bySection = new java.util.LinkedHashMap<>();
        for (Setting s : all) bySection.computeIfAbsent(s.section(), k -> new ArrayList<>()).add(s);
        List<Setting> defaults = bySection.getOrDefault("DEFAULT", List.of());

        for (var e : bySection.entrySet()) {
            Setting retry = last(e.getValue(), "maxretry");
            Setting find = last(e.getValue(), "findtime");
            if (retry == null && find == null) continue;
            // A jail that is off cannot be guessed past; [DEFAULT] is always checked.
            if (!e.getKey().equals("DEFAULT")) {
                Setting on = last(e.getValue(), "enabled");
                if (on == null) on = last(defaults, "enabled");
                if (on == null || !Boolean.TRUE.equals(parseBool(on.value()))) continue;
            }
            if (retry == null) retry = last(defaults, "maxretry");
            if (find == null) find = last(defaults, "findtime");

            Long maxretry = retry == null ? (Long) DEFAULT_MAXRETRY : parseLong(retry.value());
            Long findtime = find == null ? (Long) DEFAULT_FINDTIME : parseTime(find.value());
            if (maxretry == null || findtime == null || findtime <= 0 || maxretry < 1) continue; // bad-value covers it

            long perDay = (maxretry - 1) * 86400 / findtime;
            if (perDay > MAX_GUESSES_PER_DAY) {
                Setting at = last(e.getValue(), "maxretry") != null ? last(e.getValue(), "maxretry") : last(e.getValue(), "findtime");
                add(out, at, Severity.MEDIUM, "slow-guessing", "maxretry " + maxretry + " in findtime " + findtime
                        + "s lets a slow attacker make " + perDay + " tries a day and never be banned; "
                        + "lower maxretry or raise findtime");
            }
        }
    }

    // ---- value parsers, matching fail2ban's own rules ----

    /** helpers._as_bool: these words are true; everything else is false. null = not a real boolean word. */
    static Boolean parseBool(String v) {
        String s = v.toLowerCase(Locale.ROOT);
        if (Set.of("1", "on", "true", "yes").contains(s)) return true;
        if (Set.of("0", "off", "false", "no").contains(s)) return false;
        return null;
    }

    static Long parseLong(String v) {
        try {
            return Long.parseLong(v.strip());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    // Unit spellings from MyTime.str2seconds in fail2ban/server/mytime.py.
    // Note 'm' is minutes; months need 'mo' or 'mon'.
    private static final Pattern TERM = Pattern.compile(
            "\\s*([+-]?)\\s*(\\d+(?:\\.\\d+)?)\\s*(days?|da|dd?|weeks?|wee?|ww?|months?|mon?|years?|yea?|yy?"
                    + "|seconds?|sec?|ss?|minutes?|min?|mm?|hours?|hou?|hh?)?(?![a-z])",
            Pattern.CASE_INSENSITIVE);

    /** Seconds for a fail2ban time like "600", "10m", "1h 30m", "1d12h" or "-1"; null if fail2ban would reject it. */
    static Long parseTime(String v) {
        String s = v.strip();
        if (s.isEmpty()) return null;
        Matcher m = TERM.matcher(s);
        double total = 0;
        int pos = 0;
        while (pos < s.length()) {
            if (!m.find(pos) || m.start() != pos) return null;
            double n = Double.parseDouble(m.group(2)) * unitSeconds(m.group(3));
            total += m.group(1).equals("-") ? -n : n;
            pos = m.end();
            while (pos < s.length() && Character.isWhitespace(s.charAt(pos))) pos++;
        }
        return Math.round(total);
    }

    private static double unitSeconds(String unit) {
        if (unit == null) return 1;
        String u = unit.toLowerCase(Locale.ROOT);
        if (u.startsWith("mo")) return 365.25 * 86400 / 12;
        if (u.startsWith("mi") || u.equals("m") || u.equals("mm")) return 60;
        return switch (u.charAt(0)) {
            case 'd' -> 86400;
            case 'w' -> 7 * 86400;
            case 'y' -> 365.25 * 86400;
            case 'h' -> 3600;
            default -> 1; // seconds
        };
    }

    // ---- helpers ----

    /** The closest known key at most two edits away, or null. */
    static String nearest(String key) {
        // One edit for short keys, more for long ones ("maxretries" is three from "maxretry").
        if (key.length() < 4) return null; // too easy to match by chance
        String best = null;
        int bestDist = key.length() >= 10 ? 4 : key.length() >= 8 ? 3 : 2;
        for (String k : KNOWN) {
            int d = distance(key.replace('_', '.'), k.replace('_', '.'));
            if (d < bestDist) {
                bestDist = d;
                best = k;
            }
        }
        return best;
    }

    /** Levenshtein edit distance. */
    static int distance(String a, String b) {
        int[] prev = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) prev[j] = j;
        for (int i = 1; i <= a.length(); i++) {
            int[] cur = new int[b.length() + 1];
            cur[0] = i;
            for (int j = 1; j <= b.length(); j++) {
                int cost = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
                cur[j] = Math.min(Math.min(cur[j - 1] + 1, prev[j] + 1), prev[j - 1] + cost);
            }
            prev = cur;
        }
        return prev[b.length()];
    }

    private static Setting last(List<Setting> list, String key) {
        Setting found = null;
        for (Setting s : list) if (s.key().equals(key)) found = s;
        return found;
    }

    private static void add(List<Finding> out, Setting s, Severity sev, String rule, String msg) {
        out.add(new Finding(s.file(), s.line(), sev, rule, msg));
    }
}
