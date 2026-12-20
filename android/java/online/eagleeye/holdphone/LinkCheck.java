package online.eagleeye.holdphone;

import java.net.URI;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/** Local web-link checks. Runs on the phone. Nothing is sent to a server. */
public final class LinkCheck {
    private static final Set<String> SHORTENERS = new HashSet<>(Arrays.asList(
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rb.gy", "shorturl.at", "s.id",
        "cutt.ly", "is.gd", "buff.ly", "lnkd.in", "rebrand.ly", "t.ly", "shorturl.com", "tiny.cc",
        "bit.do", "adf.ly", "soo.gd", "clck.ru", "surl.li", "v.gd"));

    private static final Set<String> RISKY_TLDS = new HashSet<>(Arrays.asList(
        "xyz", "top", "click", "link", "live", "online", "site", "icu", "buzz", "cam", "rest",
        "cfd", "sbs", "monster", "quest", "cyou", "tk", "ml", "ga", "cf", "gq", "work", "loan",
        "support", "shop", "fit", "zip", "mov", "lol", "autos", "bond", "casa"));

    private static final Set<String> MULTI_SUFFIX = new HashSet<>(Arrays.asList(
        "com.ng", "co.ng", "net.ng", "org.ng", "gov.ng", "edu.ng", "com.gh", "co.ke", "co.za",
        "co.uk", "org.uk", "com.au", "com.br", "com.eg", "com.us"));

    // Brand words -> official site names. A brand word on any other site is flagged.
    private static final String[][] BRANDS = {
        {"uba", "ubagroup.com"},
        {"ubagroup", "ubagroup.com"},
        {"ubaonline", "ubagroup.com"},
        {"ubabank", "ubagroup.com"},
        {"gtbank", "gtbank.com"},
        {"gtb", "gtbank.com"},
        {"zenithbank", "zenithbank.com"},
        {"firstbank", "firstbanknigeria.com"},
        {"accessbank", "accessbankplc.com"},
        {"unionbank", "unionbankng.com"},
        {"fidelitybank", "fidelitybank.ng"},
        {"stanbic", "stanbicibtc.com"},
        {"ecobank", "ecobank.com"},
        {"wemabank", "wemabank.com"},
        {"sterlingbank", "sterling.ng"},
        {"providusbank", "providusbank.com"},
        {"jaizbank", "jaizbankplc.com"},
        {"kuda", "kuda.com"},
        {"opay", "opay.com", "opay.ng", "opayweb.com"},
        {"palmpay", "palmpay.com"},
        {"moniepoint", "moniepoint.com"},
        {"paystack", "paystack.com"},
        {"flutterwave", "flutterwave.com"},
        {"piggyvest", "piggyvest.com"},
        {"fairmoney", "fairmoney.com"},
        {"nirsal", "nirsalmfb.ng"},
        {"mtn", "mtn.ng", "mtn.com", "mtnonline.com", "mtn.co.za"},
        {"airtel", "airtel.com", "airtel.ng", "airtel.com.ng", "airtelafrica.com"},
        {"globacom", "gloworld.com"},
        {"glo", "gloworld.com"},
        {"9mobile", "9mobile.com.ng"},
        {"jumia", "jumia.com.ng", "jumia.com", "jumia.ng"},
        {"konga", "konga.com"},
        {"bet9ja", "bet9ja.com"},
        {"sportybet", "sportybet.com"},
    };

    private static final Pattern IPV4 = Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}$");
    private static final Pattern DOMAINISH = Pattern.compile("^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$");
    private static final Pattern SCHEME = Pattern.compile("^[a-z][a-z0-9+.-]*://", Pattern.CASE_INSENSITIVE);
    private static final Pattern LOGIN_WORDS = Pattern.compile("(login|signin|sign-in|verify|account|update|secure|confirm|wallet|otp|payment|billing|recover|unlock)", Pattern.CASE_INSENSITIVE);

    private LinkCheck() {}

    private static ScamText.Finding f(String code, String severity, String title, String detail, String advice) {
        return new ScamText.Finding(code, severity, title, detail, advice);
    }

    private static boolean has(Pattern p, String s) { return p.matcher(s).find(); }

    /** Returns the site name (the part a site owner registers), for example uba.group. */
    public static String baseDomain(String host) {
        if (host == null) return "";
        String h = host.toLowerCase(Locale.ROOT);
        while (h.startsWith(".")) h = h.substring(1);
        while (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        String[] parts = h.split("\\.");
        if (parts.length <= 2) return h;
        String lastTwo = parts[parts.length - 2] + "." + parts[parts.length - 1];
        if (MULTI_SUFFIX.contains(lastTwo) && parts.length >= 3) {
            return parts[parts.length - 3] + "." + lastTwo;
        }
        return lastTwo;
    }

    /** Pull the first link out of a message or a pasted address. */
    public static String firstLink(String text) {
        if (text == null) return "";
        String t = text.trim();
        if (t.isEmpty()) return "";
        for (String w : t.split("\\s+")) {
            String s = clean(w, true);
            if (s.regionMatches(true, 0, "http://", 0, 7) || s.regionMatches(true, 0, "https://", 0, 8) || s.toLowerCase(Locale.ROOT).startsWith("www.")) return s;
        }
        String[] parts = t.split("\\s+");
        if (parts.length == 1) {
            String s = clean(parts[0], false);
            String low = s.toLowerCase(Locale.ROOT);
            int slash = low.indexOf('/');
            String hostOnly = slash >= 0 ? low.substring(0, slash) : low;
            if (hostOnly.contains(".") && !hostOnly.contains("@") && DOMAINISH.matcher(hostOnly).matches()) return s;
        }
        return "";
    }

    private static String clean(String word, boolean trimTail) {
        String s = word.replaceAll("^[(\"'<\\[]+", "");
        if (trimTail) s = s.replaceAll("[)\"'>,.;:!?\\]]+$", "");
        else s = s.replaceAll("[)\"'>,;:!?\\]]+$", "");
        return s;
    }

    /** Checks one link or a message that contains a link. Returns a result with kind "link". */
    public static ScamText.Result analyze(String text) {
        List<ScamText.Finding> findings = new ArrayList<>();
        ScamText.AiStyle none = new ScamText.AiStyle("low", new ArrayList<String>(), "");
        String link = firstLink(text);
        if (link.isEmpty()) {
            findings.add(f("no_link", "medium", "No link found", "Paste one web address, for example https://example.com", "Paste the link you received and check it again."));
            return new ScamText.Result("CHECK", "link", "", findings, none, "");
        }
        String low = link.toLowerCase(Locale.ROOT);
        boolean secure = low.startsWith("https://");
        boolean hadScheme = has(SCHEME, link);
        String toParse = hadScheme ? link : "https://" + link;
        URI uri;
        try {
            uri = new URI(toParse);
        } catch (Exception e) {
            findings.add(f("bad_link", "medium", "Hold could not read this link", "The link is broken or has odd characters.", "Do not open it. Type the company address yourself."));
            return new ScamText.Result("CHECK", "link", "", findings, none, "");
        }
        String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
        while (host.endsWith(".")) host = host.substring(0, host.length() - 1);
        String userInfo = uri.getRawUserInfo();
        String base = baseDomain(host);
        String rest = (uri.getRawPath() == null ? "" : uri.getRawPath());
        if (uri.getRawQuery() != null) rest = rest + "?" + uri.getRawQuery();

        if (host.isEmpty()) {
            findings.add(f("bad_host", "medium", "The link has no site name", "Hold could not find a site name in this link.", "Do not open it. Type the company address yourself."));
            return new ScamText.Result("CHECK", "link", "", findings, none, "");
        }

        if (userInfo != null && !userInfo.isEmpty()) {
            findings.add(f("hidden_site", "high", "The link hides the real site", "The text before the @ sign is not the site. The real site starts after the @ sign.", "Do not open the link. Type the company address yourself."));
        }
        if (ipHost(host)) {
            findings.add(f("number_address", "high", "The link uses a number address", "Real companies use a site name. A number address can change hands and is often used by scam sites.", "Do not open the link. Use the company app or type its address yourself."));
        } else if (host.contains("xn--")) {
            findings.add(f("lookalike_letters", "high", "The site name uses lookalike letters", "The xn-- code means the site name uses letters from another alphabet that look like normal letters.", "Do not open the link. Type the company address yourself."));
        }
        if (!secure) {
            findings.add(f("no_https", "medium", "The link is not encrypted", "The link starts with http, so other people on the network can see and change what you send.", "Do not enter a password, card number or code on this site."));
        }
        if (!hadScheme) {
            findings.add(f("no_scheme", "medium", "The link has no https://", "Hold guessed the site. Check the site name before you continue.", "Open the link only if you know the site name."));
        }
        if (SHORTENERS.contains(host)) {
            findings.add(f("short_link", "medium", "The link is shortened", "A shortened link hides the real site until it opens.", "Do not open it from a message. Open the company app or type its address yourself."));
        }
        int lastDot = host.lastIndexOf('.');
        String tld = lastDot >= 0 ? host.substring(lastDot + 1) : "";
        int hyphenCount = 0;
        for (int i = 0; i < host.length(); i++) if (host.charAt(i) == '-') hyphenCount++;
        String matched = brandHit(host, base);
        if (matched != null) {
            findings.add(f("brand_lookalike", "high", "This link copies the name of " + matched, "The site name is not the official site for " + matched + ". Scam sites copy bank and payment names.", "Do not enter your password, card number or code. Open the official app."));
        } else if (RISKY_TLDS.contains(tld)) {
            findings.add(f("risky_ending", "medium", "The site ends in ." + tld, "This ending is cheap and often used by short-lived scam sites.", "Check the site name. Do not pay or share details unless you know the company."));
        }
        if (hyphenCount >= 3) {
            findings.add(f("many_hyphens", "medium", "The site name has many hyphens", "Scam sites add words and hyphens to copy a real company name.", "Check the site name. Type the company address yourself."));
        }
        if (host.length() > 38 || host.split("\\.").length >= 5) {
            findings.add(f("long_site", "medium", "The site name is long", "Scam sites add many words to look like a real company address.", "Read the site name from the end, then decide."));
        }
        if (has(LOGIN_WORDS, rest) && (hyphenCount > 0 || RISKY_TLDS.contains(tld) || !secure)) {
            findings.add(f("login_words", "medium", "The link asks you to log in on an unsafe site", "The address mixes a login request with a site that has other warning signs.", "Close the page. Open the company app and log in there."));
        }

        boolean high = false;
        for (ScamText.Finding x : findings) if ("high".equals(x.severity)) high = true;
        String verdict = high ? "HOLD" : (!findings.isEmpty() ? "CHECK" : "OK");
        return new ScamText.Result(verdict, "link", host, findings, none, "");
    }

    private static boolean ipHost(String host) {
        if (host.startsWith("[") && host.endsWith("]")) return true;
        if (has(IPV4, host)) {
            for (String p : host.split("\\.")) {
                try { if (Integer.parseInt(p) > 255) return false; } catch (Exception e) { return false; }
            }
            return true;
        }
        return false;
    }

    /** Returns the brand word if the host looks like a brand but is not on its official site. */
    private static String brandHit(String host, String base) {
        if (ipHost(host)) return null;
        String hostNoWww = host.startsWith("www.") ? host.substring(4) : host;
        String[] labels = hostNoWww.split("\\.");
        for (String[] row : BRANDS) {
            String brand = row[0];
            boolean official = false;
            for (int i = 1; i < row.length; i++) {
                if (base.equals(row[i]) || hostNoWww.equals(row[i])) { official = true; break; }
            }
            if (official) continue;
            for (String label : labels) {
                String[] tokens = label.split("[._-]");
                for (String c : tokens) {
                    if (c.equals(brand)) return brand.toUpperCase(Locale.ROOT);
                    if (brand.length() >= 4 && c.contains(brand) && c.length() <= brand.length() + 8) return brand.toUpperCase(Locale.ROOT);
                }
            }
        }
        return null;
    }
}
