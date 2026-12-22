package fail2banlint;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import fail2banlint.JailFile.Setting;

/** The checks. Each one is a mistake that fail2ban accepts quietly or that stops it starting. */
public final class Rules {

    public enum Severity { HIGH, MEDIUM, LOW }

    public record Finding(String file, int line, Severity severity, String rule, String message, String fix) {}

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

    // Text that may hold a '#' or be a whole expression, so a '#' in it proves nothing.
    static final Set<String> FREE_TEXT = Set.of("failregex", "ignoreregex", "prefregex", "datepattern",
            "journalmatch", "ignorecommand", "bantime.formula");
    // Settings of fail2ban itself. Nothing reads them from a jail file.
    static final Set<String> SERVER_KEYS = Set.of("loglevel", "logtarget", "syslogsocket", "socket",
            "pidfile", "dbfile", "dbmaxmatches", "dbpurgeage", "allowipv6");

    // Jail names from old guides (fail2ban 0.8) -> what they are called since 0.9.
    static final Map<String, String> OLD_NAMES = Map.of("ssh", "sshd", "ssh-iptables", "sshd", "ssh-ddos", "sshd",
            "sshd-ddos", "sshd", "sshd", "sshd", "apache", "apache-auth", "sasl", "postfix-sasl",
            "couriersmtp", "courier-smtp", "courierauth", "courier-auth");
    // Jails that limit request floods or scanners. Many hits a minute are normal there,
    // and nobody is guessing a password, so slow-guessing leaves them alone.
    private static final Pattern NOT_LOGIN = Pattern.compile("dos|limit|flood|bot|scan|404|noscript|overflow|nohome");

    // jail.conf's own values, used when no file given sets them.
    static final long DEFAULT_MAXRETRY = 5;
    static final long DEFAULT_FINDTIME = 600;
    // The stock settings (5 in 10m) already allow 576 tries a day; flag what is far above that.
    static final long MAX_GUESSES_PER_DAY = 2000;

    private final List<Finding> out = new ArrayList<>();
    /** Section -> key -> the setting that counts, which is the last one read. */
    private final Map<String, Map<String, Setting>> effective = new LinkedHashMap<>();
    /** Names in filter.d, or null when only single files were given. */
    private final Set<String> filters;

    private Rules(Set<String> filters) {
        this.filters = filters;
    }

    /** Check single files, in the order fail2ban reads them. */
    public static List<Finding> check(List<JailFile> files) {
        return check(files, null);
    }

    /**
     * Check files, in the order fail2ban reads them. When they are the whole config folder,
     * filters holds the names found in filter.d; that also allows checks for what is missing.
     */
    public static List<Finding> check(List<JailFile> files, Set<String> filters) {
        Rules r = new Rules(filters);
        for (JailFile f : files) {
            for (JailFile.Problem p : f.problems) {
                r.out.add(new Finding(p.file(), p.line(), Severity.HIGH, p.rule(), p.message(), p.fix()));
            }
            for (Setting s : f.settings) {
                r.effective.computeIfAbsent(s.section(), k -> new LinkedHashMap<>()).put(s.key(), s);
            }
        }
        for (JailFile f : files) for (Setting s : f.settings) r.checkSetting(s);
        for (String jail : r.effective.keySet()) r.checkSlowGuessing(jail);
        for (JailFile f : files) r.checkJails(f);
        if (filters != null) r.checkSomethingIsOn(files);

        List<String> order = files.stream().map(j -> j.name).toList();
        r.out.sort(Comparator.comparingInt((Finding f) -> order.indexOf(f.file())).thenComparingInt(Finding::line));
        return r.out;
    }

    /** The setting a jail really uses: its own, or the one in [DEFAULT]. null when neither is set. */
    private Setting lookup(String section, String key) {
        Setting own = effective.getOrDefault(section, Map.of()).get(key);
        return own != null ? own : effective.getOrDefault("DEFAULT", Map.of()).get(key);
    }

    /**
     * False when a jail is certainly off, so its other settings do no harm. With single files
     * we cannot know: Debian, for example, turns sshd on in a file of its own.
     * An unreadable value counts as on, because the user meant something by it.
     */
    private boolean maybeOn(String section) {
        if (section.equals("DEFAULT")) return true;
        Setting own = effective.getOrDefault(section, Map.of()).get("enabled");
        Setting on = own != null ? own : lookup("DEFAULT", "enabled");
        if (own == null && filters == null) return true;
        return on != null && !Boolean.FALSE.equals(parseBool(on.value()));
    }

    private void checkSetting(Setting s) {
        String key = s.key();
        String v = s.value();
        if (s.section().equals("INCLUDES")) return;

        if (SERVER_KEYS.contains(key)) {
            add(s, Severity.LOW, "wrong-file", "'" + key + "' is a setting of fail2ban itself; in a jail file it does nothing",
                    "move it to [DEFAULT] in fail2ban.local");
        } else if (!KNOWN.contains(key) && !key.startsWith("action_")) {
            String near = nearest(key);
            if (near != null) add(s, Severity.MEDIUM, "typo-key",
                    "'" + key + "' is not a fail2ban option, so it is ignored as written", near + " = " + v);
        }

        // A later file replaced this value, or its jail is off: nothing uses it.
        if (effective.get(s.section()).get(key) != s) return;
        if (!maybeOn(s.section())) return;

        // In these files '%' starts a %(name)s reference. fail2ban reads every option it knows.
        if (KNOWN.contains(key) && v.replace("%%", "").replaceAll("%\\([^)]+\\)s", "").contains("%")) {
            add(s, Severity.HIGH, "percent", "a bare '%' in '" + key + "'; fail2ban will not start with this file",
                    "write %% for each % that is not part of %(name)s");
            return;
        }

        // fail2ban's only inline comment is ';'. A '#' after a value stays in the value.
        // Times are the exception: fail2ban works them out with Python, which skips '# ...'.
        Matcher hash = Pattern.compile("\\s#").matcher(v);
        if (KNOWN.contains(key) && !FREE_TEXT.contains(key) && !TIME_KEYS.contains(key) && hash.find()) {
            boolean bool = BOOL_KEYS.contains(key);
            boolean number = INT_KEYS.contains(key);
            String effect = bool ? "'" + key + "' reads as false"
                    : number ? "this is not a number and fail2ban will not start" : "it becomes part of the value";
            add(s, bool || number ? Severity.HIGH : Severity.MEDIUM, "hash-comment",
                    "'#' does not start a comment after a value, so " + effect,
                    bool || number ? key + " = " + v.substring(0, hash.start()).strip() + " ; "
                            + v.substring(hash.end()).strip() : "use ' ;' in place of ' #', or give the comment its own line");
            v = v.substring(0, hash.start()).strip(); // check the rest as the user meant it
        }

        if (key.equals("action") && v.isEmpty()) {
            add(s, Severity.HIGH, "no-action", "'action' is empty, so attackers are found and never banned",
                    "delete this line to get the normal ban back, or write action = %(action_)s");
        }

        // Values built with %(name)s or <tag> are filled in by fail2ban later; skip them.
        if (v.contains("%(") || v.contains("<")) return;

        if (BOOL_KEYS.contains(key) && parseBool(v) == null) {
            add(s, Severity.HIGH, "bad-value", "'" + v + "' is not a yes/no word fail2ban knows, so '" + key
                    + "' reads as false", key + " = true");
        }
        if (INT_KEYS.contains(key) && !v.matches("[+-]?\\d+")) {
            add(s, Severity.HIGH, "bad-value", "'" + v + "' is not a whole number; fail2ban will not start",
                    key + " = " + (key.equals("maxlines") ? 1 : DEFAULT_MAXRETRY));
        }
        Long secs = TIME_KEYS.contains(key) ? parseTime(v) : null;
        // An empty bantime.maxtime or bantime.rndtime means "no limit"; an empty bantime is an error.
        boolean unset = v.isEmpty() && key.startsWith("bantime.");
        if (TIME_KEYS.contains(key) && secs == null && !unset) {
            add(s, Severity.HIGH, "bad-value", "'" + v + "' is not a time fail2ban understands; it will not start",
                    "use seconds or a unit like 30m, 1h, 1d: " + key + " = " + (key.equals("findtime") ? "10m" : "1h"));
        }

        if (key.equals("enabled") && s.section().equals("DEFAULT") && Boolean.TRUE.equals(parseBool(v))) {
            Setting skip = lookup("DEFAULT", "skip_if_nologs");
            if (skip == null || !Boolean.TRUE.equals(parseBool(skip.value()))) {
                add(s, Severity.HIGH, "default-enabled", "this turns on every jail in jail.conf, and fail2ban will not "
                        + "start when one of them has no log file", "delete it, and put enabled = true under each jail you want");
            }
        }
        if (key.equals("bantime") && secs != null && secs >= 0 && secs < 300) {
            // Short first bans are fine, and suggested in jail.conf, when repeat offenders get longer ones.
            Setting grow = lookup(s.section(), "bantime.increment");
            if (grow == null || !Boolean.TRUE.equals(parseBool(grow.value()))) {
                add(s, Severity.MEDIUM, "bantime-short", "a ban of " + secs + "s barely slows a password-guessing script",
                        "bantime = 1h, or add bantime.increment = true so repeat bans grow");
            }
        }
        if (key.equals("ignoreip")) checkIgnoreIp(s, v);
    }

    private void checkIgnoreIp(Setting s, String v) {
        // fail2ban splits ignoreip on spaces, commas and new lines (helpers.splitwords).
        for (String entry : v.split("[\\s,]+")) {
            if (entry.isEmpty() || entry.startsWith("file:")) continue;
            Net net = Net.parse(entry);
            if (net != null) {
                if (net.isWide()) {
                    add(s, Severity.HIGH, "ignoreip-wide", "'" + entry + "' covers " + net.describeSize()
                            + "; none of them can ever be banned", "list only the addresses you use, for example 203.0.113.7");
                }
                continue;
            }
            int slash = entry.indexOf('/');
            if (slash > 0 && Net.parse(entry.substring(0, slash)) != null) {
                // The address is fine, so the part after '/' is what is wrong.
                String mask = entry.substring(slash + 1);
                if (mask.matches("\\d+")) {
                    add(s, Severity.MEDIUM, "ignoreip-bad", "'/" + mask + "' is too big, so '" + entry
                            + "' covers one address, not a network", "write " + entry.substring(0, slash) + "/24 for a normal home network");
                } else if (Net.parse(mask) != null) {
                    add(s, Severity.HIGH, "ignoreip-bad", "'" + mask + "' is not a valid network mask; fail2ban will not start",
                            "use a length: " + entry.substring(0, slash) + "/24");
                }
                continue;
            }
            // Only complain about things that look like an address; others are host names.
            if (entry.matches("[0-9a-fA-F.:/*\\[\\]-]+") && entry.matches(".*[.:].*")) {
                Matcher star = Pattern.compile("(\\d+\\.\\d+\\.\\d+)\\.\\*").matcher(entry);
                add(s, Severity.MEDIUM, "ignoreip-bad", "'" + entry + "' is not an address or CIDR range; fail2ban "
                        + "looks it up as a host name and it never matches",
                        star.matches() ? "write " + star.group(1) + ".0/24" : "write a full address or a range like 192.168.1.0/24");
            }
        }
    }

    /**
     * An attacker who stays one try under maxretry in every findtime window is never banned.
     * Checked once where the numbers are set ([DEFAULT] or a jail), using [DEFAULT] for the
     * missing one, so jails that just inherit are not reported again.
     */
    private void checkSlowGuessing(String jail) {
        Map<String, Setting> own = effective.get(jail);
        Setting at = own.containsKey("maxretry") ? own.get("maxretry") : own.get("findtime");
        if (at == null || !maybeOn(jail) || NOT_LOGIN.matcher(jail).find()) return;
        Setting retry = lookup(jail, "maxretry");
        Setting find = lookup(jail, "findtime");
        Long maxretry = retry == null ? (Long) DEFAULT_MAXRETRY : parseLong(retry.value());
        Long findtime = find == null ? (Long) DEFAULT_FINDTIME : parseTime(find.value());
        if (maxretry == null || findtime == null || findtime <= 0 || maxretry < 1) return; // bad-value covers it
        maxretry = Math.min(maxretry, 1_000_000_000L); // keeps the sum below from overflowing

        long perDay = (maxretry - 1) * 86400 / findtime;
        if (perDay <= MAX_GUESSES_PER_DAY) return;
        String fix = "lower maxretry";
        for (String longer : List.of("10m", "1h", "1d")) {
            long now = (maxretry - 1) * 86400 / parseTime(longer);
            if (now <= MAX_GUESSES_PER_DAY) {
                fix = "findtime = " + longer + " (at most " + now + " a day)";
                break;
            }
        }
        add(at, Severity.MEDIUM, "slow-guessing", "maxretry " + maxretry + " in findtime " + findtime
                + "s: a slow attacker gets " + perDay + " tries a day and is never banned", fix);
    }

    /** Jails with no filter, and jails with settings that nobody switched on. */
    private void checkJails(JailFile f) {
        for (var e : f.sections.entrySet()) {
            String jail = e.getKey();
            Map<String, Setting> own = effective.getOrDefault(jail, Map.of());
            if (jail.equals("DEFAULT") || jail.equals("INCLUDES") || own.isEmpty()) continue;
            // Report each jail once, in the last file that has it: that is the user's own.
            Setting lastSet = null;
            for (Setting s : own.values()) if (s.file().equals(f.name)) lastSet = s;
            if (lastSet == null) continue;

            if (!maybeOn(jail)) {
                // jail.conf holds dozens of jails that are off on purpose.
                if (filters != null && !own.containsKey("enabled") && !isStock(f.name)) {
                    out.add(new Finding(f.name, e.getValue(), Severity.MEDIUM, "jail-off", "[" + jail
                            + "] has settings here but is never switched on", "add enabled = true under [" + jail + "]"));
                }
                continue;
            }
            String filter = filterOf(jail);
            if (filter == null) continue;
            boolean missing = filters != null ? !filters.contains(filter)
                    : OLD_NAMES.containsKey(jail.toLowerCase(Locale.ROOT)) && !jail.equals("sshd") && !own.containsKey("filter");
            // With several files, say it where the jail is switched on.
            Setting on = own.get("enabled");
            if (!missing || (on != null && !on.file().equals(f.name))) continue;
            String now = OLD_NAMES.get(jail.toLowerCase(Locale.ROOT));
            out.add(new Finding(f.name, e.getValue(), Severity.HIGH, "no-filter", filters != null
                    ? "there is no filter '" + filter + "', so fail2ban skips the jail [" + jail + "]"
                    : "fail2ban comes with no filter '" + filter + "', so unless you made one it skips the jail [" + jail + "]",
                    now != null ? "rename the section to [" + now + "]"
                            : "add filter = <a name from filter.d>, or create filter.d/" + filter + ".conf"));
        }
    }

    /** The filter file a jail uses, or null when it is not a plain name. */
    private String filterOf(String jail) {
        Setting s = lookup(jail, "filter");
        String v = s == null ? jail : s.value().replace("%(__name__)s", jail);
        int options = v.indexOf('[');
        if (options >= 0) v = v.substring(0, options);
        v = v.strip();
        return v.isEmpty() || !v.matches("[\\w.-]+") ? null : v;
    }

    private static boolean isStock(String file) {
        return file.endsWith("jail.conf");
    }

    /** Only for a whole folder: a config where no jail runs protects nothing. */
    private void checkSomethingIsOn(List<JailFile> files) {
        for (String jail : effective.keySet()) {
            if (!jail.equals("DEFAULT") && !jail.equals("INCLUDES") && maybeOn(jail)) return;
        }
        out.add(new Finding(files.get(files.size() - 1).name, 0, Severity.HIGH, "nothing-on",
                "no jail is switched on in any file, so fail2ban bans nobody",
                "put [sshd] and enabled = true in jail.local"));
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

    // The unit spellings, in the order MyTime.str2seconds in fail2ban/server/mytime.py
    // replaces them. Note 'm' is minutes; months need 'mo' or 'mon'.
    private static final Map<Pattern, String> UNITS = new LinkedHashMap<>();
    static {
        unit("days?|da|dd?", "86400");
        unit("weeks?|wee?|ww?", "604800");
        unit("months?|mon?", "2629800"); // a year / 12
        unit("years?|yea?|yy?", "31557600");
        unit("seconds?|sec?|ss?", "1");
        unit("minutes?|min?|mm?", "60");
        unit("hours?|hou?|hh?", "3600");
    }

    private static void unit(String names, String seconds) {
        UNITS.put(Pattern.compile("(?i)(?<=[\\d\\s])(" + names + ")\\b"), "*" + seconds);
    }

    /**
     * Seconds for a fail2ban time like "600", "10m", "1h 30m", "24*60*60" or "-1"; null if
     * fail2ban would reject it. fail2ban turns units into "*3600" and lets Python work out
     * the sum, so sums and a trailing "# comment" are valid too.
     */
    static Long parseTime(String v) {
        String s = v.replaceAll("#.*", "").replaceAll("(?i)(?<=[a-z])(\\d)", " $1");
        for (var u : UNITS.entrySet()) s = u.getKey().matcher(s).replaceAll(u.getValue());
        s = s.replaceAll("(\\d)\\s+(\\d)", "$1+$2");
        double total = new Sum(s).value();
        return Double.isNaN(total) || Double.isInfinite(total) ? null : Math.round(total);
    }

    /** Works out + - * / and brackets. Any other text gives NaN. */
    private static final class Sum {
        private static final Pattern NUMBER = Pattern.compile("0+(?![\\d.])|[1-9]\\d*(\\.\\d*)?|0*\\.\\d+|0+\\.\\d*");
        private final String s;
        private int pos;
        private int depth;

        Sum(String s) {
            this.s = s;
        }

        double value() {
            double v = add();
            return pos == s.length() ? v : Double.NaN;
        }

        private double add() {
            double v = multiply();
            while (true) {
                if (take('+')) v += multiply();
                else if (take('-')) v -= multiply();
                else return v;
            }
        }

        private double multiply() {
            double v = single();
            while (true) {
                if (take('*')) v *= single();
                else if (take('/')) v /= single();
                else return v;
            }
        }

        private double single() {
            if (++depth > 100) return Double.NaN; // a wall of brackets is not a time
            try {
                if (take('-')) return -single();
                if (take('+')) return single();
                if (take('(')) {
                    double v = add();
                    return take(')') ? v : Double.NaN;
                }
                Matcher m = NUMBER.matcher(s).region(pos, s.length());
                if (!m.lookingAt()) return Double.NaN;
                pos = m.end();
                double v = Double.parseDouble(m.group());
                skipSpace();
                return v;
            } finally {
                depth--;
            }
        }

        private boolean take(char c) {
            skipSpace();
            if (pos >= s.length() || s.charAt(pos) != c) return false;
            pos++;
            skipSpace();
            return true;
        }

        private void skipSpace() {
            while (pos < s.length() && Character.isWhitespace(s.charAt(pos))) pos++;
        }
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

    private void add(Setting s, Severity sev, String rule, String msg, String fix) {
        out.add(new Finding(s.file(), s.line(), sev, rule, msg, fix));
    }
}
