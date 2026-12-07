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
        assert rules("[DEFAULT]\nfindtime = 10m\n[sshd]\nmaxretry = 20\n").isEmpty();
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
}
