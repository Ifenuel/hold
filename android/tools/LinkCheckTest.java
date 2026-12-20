import online.eagleeye.holdphone.LinkCheck;
import online.eagleeye.holdphone.ScamText;

public class LinkCheckTest {
    static int fail = 0;
    static void check(String name, String text, String expect) {
        ScamText.Result r = LinkCheck.analyze(text);
        boolean ok = expect.equals(r.verdict);
        if (!ok) fail++;
        System.out.println((ok ? "PASS " : "FAIL ") + name + " -> " + r.verdict + " (want " + expect + ")" + (r.findings.isEmpty() ? "" : " [" + ScamText.reasonLine(r) + "]"));
    }
    static void checkContains(String name, String text, String code) {
        ScamText.Result r = LinkCheck.analyze(text);
        boolean ok = false;
        for (ScamText.Finding f : r.findings) if (f.code.equals(code)) ok = true;
        if (!ok) fail++;
        System.out.println((ok ? "PASS " : "FAIL ") + name + " -> " + r.verdict + " (want clue " + code + ")");
    }
    public static void main(String[] args) {
        check("official_uba", "https://www.ubagroup.com/", "OK");
        check("official_gtbank", "https://gtbank.com/", "OK");
        check("official_kuda", "https://kuda.com", "OK");
        check("official_mtn_ng", "https://www.mtn.ng/", "OK");
        check("official_airtel_ng", "https://airtel.com.ng/", "OK");
        check("official_fidelity", "https://www.fidelitybank.ng/", "OK");
        check("official_paystack", "https://paystack.com/pay/abc123", "OK");
        check("generic_site", "https://github.com/Ifenuel", "OK");
        check("generic_global", "https://globalnews.com/", "OK");
        check("generic_login_https", "https://www.example.com/login", "OK");
        check("message_with_official_link", "Your receipt is at https://www.jumia.com.ng/orders/123", "OK");
        check("plain_http", "http://example.com", "CHECK");
        check("short_link", "https://bit.ly/abc123", "CHECK");
        check("risky_tld", "https://cheapdeals.shop/", "CHECK");
        check("no_scheme", "www.example.com", "CHECK");
        check("no_link", "hello there", "CHECK");
        check("brand_hyphen", "https://uba-login.xyz/account", "HOLD");
        check("brand_prefix", "https://gtbank-secure.com/", "HOLD");
        check("brand_in_subdomain", "https://kuda.verify-account.com/", "HOLD");
        check("brand_dash_domain", "https://palmpay-support.top/", "HOLD");
        check("brand_typo", "https://zenithbankonline.xyz/", "HOLD");
        check("brand_in_message", "Click https://opay-bonus.xyz to claim", "HOLD");
        check("number_address", "http://192.168.10.5/login", "HOLD");
        check("hidden_site", "https://uba.com@evil-site.example/", "HOLD");
        check("lookalike_letters", "https://xn--ubagroup-8ya.com/", "HOLD");
        checkContains("brand_clue", "https://uba-login.xyz/account", "brand_lookalike");
        checkContains("short_clue", "https://bit.ly/abc123", "short_link");
        if (fail > 0) { System.out.println("FAILED: " + fail); System.exit(1); }
        System.out.println("ALL PASS");
    }
}
