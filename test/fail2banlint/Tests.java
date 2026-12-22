package fail2banlint;

import java.util.List;
import java.util.stream.Collectors;

import fail2banlint.Rules.Finding;

/** Plain-assert tests, run with "java -ea" so no test library is needed. */
public final class Tests {

    public static void main(String[] args) throws Exception {
        if (!Tests.class.desiredAssertionStatus()) throw new AssertionError("run with java -ea");
        parsesSectionsContinuationsAndComments();
        timesMatchFail2ban();
        cleanConfigHasNoFindings();
        duplicatesAndSyntaxAreHigh();
        hashCommentTurnsEnabledOff();
        badValuesAreFlagged();
        typoKeysGetASuggestion();
        ignoreIpWideAndBad();
        slowGuessingUsesDefaultSection();
        defaultEnabledAndShortBan();
        laterFileDefaultsApply();
        evenlyIndentedSectionsAreNotContinuations();
        headerAndEmptyValueComments();
        defaultSectionMayRepeat();
        timesMayBeSums();
        hashNextToNumbersTimesAndRegexes();
        overriddenAndSwitchedOffValuesAreQuiet();
        shortBanIsFineWhenBansGrow();
        barePercent();
        emptyAction();
        settingsOfTheServer();
        oldJailNames();
        wholeFolder();
        folderIsReadInFail2banOrder();
        outputIsSafe();
        System.out.println("all tests passed");
    }

    static List<String> rules(String... texts) {
        List<JailFile> files = new java.util.ArrayList<>();
        for (int i = 0; i < texts.length; i++) files.add(JailFile.parse("f" + i, texts[i]));
        return Rules.check(files).stream().map(Finding::rule).collect(Collectors.toList());
    }

    static void parsesSectionsContinuationsAndComments() {
        JailFile f = JailFile.parse("x", "# top\n[DEFAULT]\nIgnoreIP = 127.0.0.1/8\n    10.0.0.0/8 ; lan\n  # note\n\n[sshd]\nenabled: true\n");
        assert f.problems.isEmpty() : f.problems;
        assert f.settings.size() == 2 : f.settings;
        JailFile.Setting ip = f.settings.get(0);
        assert ip.key().equals("ignoreip") && ip.line() == 3;
        assert ip.value().equals("127.0.0.1/8\n10.0.0.0/8") : ip.value();
        assert f.settings.get(1).section().equals("sshd") && f.settings.get(1).value().equals("true");
    }

    static void timesMatchFail2ban() {
        assert Rules.parseTime("600") == 600;
        assert Rules.parseTime("10m") == 600;
        assert Rules.parseTime("1h 30m") == 5400;
        assert Rules.parseTime("1d12h") == 129600;
        assert Rules.parseTime("1hour+30min") == 5400;
        assert Rules.parseTime("2 weeks") == 1209600;
        assert Rules.parseTime("-1") == -1;
        assert Rules.parseTime("1mo") == 2629800; // a year / 12, as in mytime.py
        assert Rules.parseTime("10mins") == null; // fail2ban's own parser rejects this too
        assert Rules.parseTime("ten minutes") == null;
        assert Rules.parseTime("") == null;
    }

    static void cleanConfigHasNoFindings() {
        String conf = """
                [DEFAULT]
                bantime = 1h
                findtime = 10m
                maxretry = 5
                ignoreip = 127.0.0.1/8 ::1 192.168.1.0/24 ; home LAN
                bantime.increment = true

                [sshd]
                enabled = true
                port = 2222
                """;
        assert rules(conf).isEmpty() : rules(conf);
    }

    static void duplicatesAndSyntaxAreHigh() {
        List<String> r = rules("[sshd]\nenabled = true\nenabled = false\n[sshd]\nport 22\n");
        assert r.equals(List.of("duplicate", "duplicate", "syntax")) : r;
        assert rules("maxretry = 3\n").equals(List.of("syntax"));
        assert rules("\uFEFF[sshd]\nenabled = true\n").equals(List.of("syntax"));
    }

    static void hashCommentTurnsEnabledOff() {
        List<Finding> f = Rules.check(List.of(JailFile.parse("x", "[sshd]\nenabled = true # on\n")));
        assert f.size() == 1 && f.get(0).rule().equals("hash-comment") : f;
        assert f.get(0).severity() == Rules.Severity.HIGH;
        // ';' is a real inline comment, so this one is fine.
        assert rules("[sshd]\nenabled = true ; on\n").isEmpty();
    }

    static void badValuesAreFlagged() {
        assert rules("[sshd]\nenabled = ture\n").equals(List.of("bad-value"));
        assert rules("[sshd]\nmaxretry = five\n").equals(List.of("bad-value"));
        assert rules("[sshd]\nbantime = 10mins\n").equals(List.of("bad-value"));
        assert rules("[sshd]\nbantime =\n").equals(List.of("bad-value"));
        assert rules("[DEFAULT]\nbantime.maxtime =\n").isEmpty();
        // Values that fail2ban fills in later are left alone.
        assert rules("[sshd]\nbantime = %(mytime)s\n").isEmpty();
    }

    static void typoKeysGetASuggestion() {
        assert rules("[sshd]\nmaxretries = 3\n").equals(List.of("typo-key"));
        assert rules("[sshd]\nban_time = 1h\n").equals(List.of("typo-key"));
        assert rules("[sshd]\nbantime_increment = true\n").equals(List.of("typo-key"));
        // A user's own substitution key is not a typo.
        assert rules("[DEFAULT]\nmy_log = /var/log/app.log\n").isEmpty();
        assert Rules.nearest("enable").equals("enabled");
    }

    static void ignoreIpWideAndBad() {
        assert rules("[DEFAULT]\nignoreip = 0.0.0.0/0\n").equals(List.of("ignoreip-wide"));
        assert rules("[DEFAULT]\nignoreip = 203.0.113.0/255.0.0.0\n").equals(List.of("ignoreip-wide"));
        assert rules("[DEFAULT]\nignoreip = 2001:db8::/16\n").equals(List.of("ignoreip-wide"));
        assert rules("[DEFAULT]\nignoreip = 10.0.0.0/8, 172.16.0.0/12 fe80::/10\n").isEmpty();
        List<String> bad = rules("[DEFAULT]\nignoreip = 192.168.1.* 192.168.1.0/33 10.0.0 example.lan\n");
        assert bad.equals(List.of("ignoreip-bad", "ignoreip-bad", "ignoreip-bad")) : bad;
        assert Net.parse("192.168.1.0/255.0.255.0") == null;
    }

    static void slowGuessingUsesDefaultSection() {
        // 9 tries per 60 s = 12960 a day: flagged once, where it is set.
        assert rules("[DEFAULT]\nfindtime = 60\nmaxretry = 10\n[sshd]\nenabled = true\n").equals(List.of("slow-guessing"));
        // The jail sets maxretry; findtime 10m comes from [DEFAULT]. 19 tries per 10 min = 2736 a day.
        assert rules("[DEFAULT]\nfindtime = 10m\n[sshd]\nenabled = true\nmaxretry = 20\n").equals(List.of("slow-guessing"));
        // The same jail switched off is not a risk.
        assert rules("[DEFAULT]\nfindtime = 10m\n[sshd]\nenabled = false\nmaxretry = 20\n").isEmpty();
        // No 'enabled' in a single file: another file may turn it on (Debian does), so say it.
        assert rules("[sshd]\nmaxretry = 20\n").equals(List.of("slow-guessing"));
        // Common and close to the stock settings, so quiet.
        assert rules("[DEFAULT]\nfindtime = 5m\nmaxretry = 5\n").isEmpty();
        // A flood limit counts requests, not passwords.
        assert rules("[http-get-dos]\nenabled = true\nfilter = my-dos\nmaxretry = 300\nfindtime = 5m\n").isEmpty();
        // Absurd numbers must not overflow into silence.
        assert rules("[DEFAULT]\nmaxretry = 999999999999999999\n").equals(List.of("slow-guessing"));
        assert rules("[sshd]\nmaxretry = 3\nfindtime = 1h\n").isEmpty();
    }

    static void defaultEnabledAndShortBan() {
        assert rules("[DEFAULT]\nenabled = yes\n").equals(List.of("default-enabled"));
        assert rules("[sshd]\nbantime = 60\n").equals(List.of("bantime-short"));
        assert rules("[sshd]\nbantime = -1\n").isEmpty(); // -1 = banned for good
    }

    static void laterFileDefaultsApply() {
        // jail.conf sets findtime, jail.local raises maxretry: together they are weak.
        List<String> r = rules("[DEFAULT]\nfindtime = 2m\n", "[DEFAULT]\nmaxretry = 10\n");
        assert r.equals(List.of("slow-guessing")) : r;
    }

    static void evenlyIndentedSectionsAreNotContinuations() {
        JailFile f = JailFile.parse("x", "[sshd]\n  enabled = true\n  ignoreip = 10.0.0.1\n     10.0.0.2\n\n  port = 22\n");
        assert f.problems.isEmpty() && f.settings.size() == 3 : f.settings;
        assert f.settings.get(0).value().equals("true");
        assert f.settings.get(1).value().equals("10.0.0.1\n10.0.0.2");
    }

    static void headerAndEmptyValueComments() {
        JailFile f = JailFile.parse("x", "[sshd] ; ssh\nlogpath = ; none\n[nginx-http-auth] # web\nenabled = true\n");
        assert f.problems.isEmpty() : f.problems;
        assert List.copyOf(f.sections.keySet()).equals(List.of("sshd", "nginx-http-auth")) : f.sections;
        assert f.settings.get(0).value().isEmpty() : f.settings;
    }

    static void defaultSectionMayRepeat() {
        assert rules("[DEFAULT]\nbantime = 1h\n[sshd]\nenabled = true\n[DEFAULT]\nfindtime = 1h\n").isEmpty();
        // The same key in both blocks is still refused.
        assert rules("[DEFAULT]\nbantime = 1h\n[DEFAULT]\nbantime = 2h\n").equals(List.of("duplicate"));
    }

    static void timesMayBeSums() {
        // Each value was compared with fail2ban's own MyTime.str2seconds.
        assert Rules.parseTime("24*60*60") == 86400;
        assert Rules.parseTime("(1+1) * 60") == 120;
        assert Rules.parseTime("1d-1h") == 82800;
        assert Rules.parseTime("2h/4") == 1800;
        assert Rules.parseTime("1.5h") == 5400;
        assert Rules.parseTime("1m30") == 90;
        assert Rules.parseTime("60 60") == 120;
        assert Rules.parseTime("1h # one hour") == 3600;
        assert Rules.parseTime("0") == 0;
        for (String bad : List.of("0600", "forever", "1h,", "(1h", "1h)", "*2", "1/0", "1e3", "-", "(".repeat(5000))) {
            assert Rules.parseTime(bad) == null : bad;
        }
    }

    static void hashNextToNumbersTimesAndRegexes() {
        List<Finding> f = Rules.check(List.of(JailFile.parse("x", "[sshd]\nmaxretry = 5 # five\n")));
        assert f.size() == 1 && f.get(0).rule().equals("hash-comment") && f.get(0).severity() == Rules.Severity.HIGH : f;
        assert f.get(0).fix().equals("maxretry = 5 ; five") : f;
        assert rules("[sshd]\nbantime = 1h # one hour\n").isEmpty(); // works in fail2ban too
        assert rules("[sshd]\nfailregex = ^bad #\\d+ from <HOST>$\n").isEmpty();
        assert rules("[sshd]\naction = %(action_mw)s # mail me\n").equals(List.of("hash-comment"));
    }

    static void overriddenAndSwitchedOffValuesAreQuiet() {
        assert rules("[DEFAULT]\nbantime = 60\n", "[DEFAULT]\nbantime = 1h\n").isEmpty();
        assert rules("[sshd]\nenabled = false\nbantime = 60\n").isEmpty();
    }

    static void shortBanIsFineWhenBansGrow() {
        assert rules("[DEFAULT]\nbantime = 60\nbantime.increment = true\n").isEmpty();
        assert rules("[DEFAULT]\nbantime.increment = true\n[sshd]\nbantime = 60\n").isEmpty();
    }

    static void barePercent() {
        assert rules("[sshd]\ndatepattern = %Y-%m-%d\n").equals(List.of("percent"));
        assert rules("[sshd]\ndatepattern = %%Y-%%m-%%d\n").isEmpty();
        assert rules("[sshd]\nlogpath = %(sshd_log)s\n").isEmpty();
        assert rules("[DEFAULT]\nmy_password = a%b\n").isEmpty(); // never read, never expanded
    }

    static void emptyAction() {
        assert rules("[sshd]\naction =\n").equals(List.of("no-action"));
        assert rules("[sshd]\naction = %(action_)s\n").isEmpty();
    }

    static void settingsOfTheServer() {
        assert rules("[DEFAULT]\nloglevel = DEBUG\ndbpurgeage = 30d\n").equals(List.of("wrong-file", "wrong-file"));
    }

    static void oldJailNames() {
        List<Finding> f = Rules.check(List.of(JailFile.parse("x", "[ssh]\nenabled = true\n")));
        assert f.size() == 1 && f.get(0).rule().equals("no-filter") && f.get(0).fix().contains("[sshd]") : f;
        assert rules("[SSHD]\nenabled = true\n").equals(List.of("no-filter"));
        // Your own jail called ssh is fine when it names a filter.
        assert rules("[ssh]\nenabled = true\nfilter = sshd\n").isEmpty();
    }

    static List<String> folder(String local) {
        JailFile conf = JailFile.parse("jail.conf",
                "[DEFAULT]\nenabled = false\nfilter = %(__name__)s[mode=%(mode)s]\n[sshd]\nport = ssh\n[nginx-http-auth]\nport = http\n");
        return Rules.check(List.of(conf, JailFile.parse("jail.local", local)), java.util.Set.of("sshd", "nginx-http-auth"))
                .stream().map(Finding::rule).toList();
    }

    static void wholeFolder() {
        assert folder("[sshd]\nenabled = true\n").isEmpty();
        assert folder("").equals(List.of("nothing-on"));
        assert folder("[sshd]\nenabled = true\n[nginx-http-auth]\nmaxretry = 3\n").equals(List.of("jail-off"));
        assert folder("[sshd]\nenabled = true\n[nginx-http-auth]\nenabled = false\nmaxretry = 3\n").isEmpty();
        assert folder("[sshd]\nenabled = true\n[myapp]\nenabled = true\n").equals(List.of("no-filter"));
        assert folder("[sshd]\nenabled = true\n[myapp]\nenabled = true\nfilter = sshd[mode=extra]\n").isEmpty();
    }

    static void folderIsReadInFail2banOrder() throws Exception {
        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("fail2banlint");
        java.nio.file.Files.createDirectory(dir.resolve("jail.d"));
        List<String> names = List.of("jail.conf", "jail.d/a.conf", "jail.d/b.conf", "jail.local", "jail.d/a.local");
        for (String n : names) java.nio.file.Files.writeString(dir.resolve(n), "");
        java.nio.file.Files.writeString(dir.resolve("jail.d/.hidden.conf"), "");
        List<String> got = Main.jailFiles(dir).stream()
                .map(p -> dir.relativize(p).toString().replace('\\', '/')).toList();
        assert got.equals(names) : got;
    }

    static void outputIsSafe() {
        // A file from somewhere else must not be able to send control codes to the terminal.
        List<JailFile> files = List.of(JailFile.parse("x", "[sshd]\nbantime = \u001b[2J\"now\"\n"));
        List<Finding> f = Rules.check(files);
        assert !Main.text(files, f, false).contains("\u001b");
        assert Main.json(files, f).contains("\\u001b[2J\\\"now\\\"") : Main.json(files, f);
    }
}
