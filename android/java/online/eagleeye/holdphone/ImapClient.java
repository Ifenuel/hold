package online.eagleeye.holdphone;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/** Small IMAP over TLS reader used by Email Guard. Reads recent mail and extracts text. */
public final class ImapClient {
    public static final class Mail {
        public final String from, subject, date, body;
        Mail(String from, String subject, String date, String body) {
            this.from = from; this.subject = subject; this.date = date; this.body = body;
        }
    }
    private static final Pattern LITERAL = Pattern.compile("\\{(\\d+)\\}$");
    private static final int MAX_FETCH_BYTES = 300000;

    public static List<Mail> fetchRecent(String host, int port, String user, String pass, int limit) throws IOException {
        SSLSocket s = (SSLSocket) SSLSocketFactory.getDefault().createSocket();
        try {
            s.connect(new InetSocketAddress(host, port), 12000);
            s.setSoTimeout(15000);
            try {
                SSLParameters p = s.getSSLParameters();
                p.setServerNames(Collections.singletonList(new SNIHostName(host)));
                s.setSSLParameters(p);
                s.startHandshake();
            } catch (Exception ignored) {}
            return fetchRecent(s, user, pass, limit);
        } finally {
            try { s.close(); } catch (Exception ignored) {}
        }
    }

    static List<Mail> fetchRecent(Socket sock, String user, String pass, int limit) throws IOException {
        Conn c = new Conn(sock);
        String greeting = c.readLine();
        if (greeting == null || !(greeting.startsWith("* OK") || greeting.startsWith("* PREAUTH"))) {
            throw new IOException("The mail server did not answer.");
        }
        String login = c.command("A1", "LOGIN " + quote(user) + " " + quote(pass));
        if (!ok(login)) throw new IOException("Login failed. Check your email address and app password.");
        int exists = 0;
        c.write("A2", "SELECT \"INBOX\"");
        while (true) {
            String line = c.readLine();
            if (line == null) throw new EOFException("Connection closed.");
            Matcher m = Pattern.compile("\\* (\\d+) EXISTS").matcher(line);
            if (m.find()) exists = Integer.parseInt(m.group(1));
            if (line.startsWith("A2 ")) {
                if (!ok(line)) throw new IOException("Could not open the inbox.");
                break;
            }
        }
        List<Mail> out = new ArrayList<>();
        if (exists == 0) { logout(c); return out; }
        int start = Math.max(1, exists - Math.max(1, limit) + 1);
        c.write("A3", "FETCH " + start + ":" + exists + " BODY.PEEK[]");
        List<byte[]> raws = new ArrayList<>();
        while (true) {
            String line = c.readLine();
            if (line == null) throw new EOFException("Connection closed.");
            if (line.startsWith("A3 ")) {
                if (!ok(line)) throw new IOException("Could not read the inbox.");
                break;
            }
            Matcher m = LITERAL.matcher(line);
            if (m.find()) {
                int n = Integer.parseInt(m.group(1));
                byte[] data = c.readLimited(n, MAX_FETCH_BYTES);
                if (data != null && data.length > 0) raws.add(data);
            }
        }
        logout(c);
        for (byte[] raw : raws) {
            try { out.add(parse(raw)); } catch (Exception ignored) {}
        }
        return out;
    }

    private static void logout(Conn c) {
        try {
            c.write("A4", "LOGOUT");
            while (true) {
                String line = c.readLine();
                if (line == null || line.startsWith("A4 ")) break;
            }
        } catch (Exception ignored) {}
    }

    private static boolean ok(String line) {
        String u = line.toUpperCase(Locale.ROOT);
        return u.startsWith("A1 OK") || u.startsWith("A2 OK") || u.startsWith("A3 OK") || u.contains(" OK");
    }

    static String quote(String s) {
        return "\"" + (s == null ? "" : s.replace("\\", "\\\\").replace("\"", "\\\"")) + "\"";
    }

    static Mail parse(byte[] raw) throws Exception {
        String all = new String(raw, StandardCharsets.ISO_8859_1);
        int split = all.indexOf("\r\n\r\n");
        int sepLen = 4;
        if (split < 0) { split = all.indexOf("\n\n"); sepLen = 2; }
        String head = split < 0 ? all : all.substring(0, split);
        byte[] body = split < 0 ? new byte[0] : new byte[raw.length - (split + sepLen)];
        if (split >= 0) System.arraycopy(raw, split + sepLen, body, 0, body.length);
        Map<String, String> headers = parseHeaders(head);
        String from = decodeWords(cleanHeader(headers.get("from")));
        String subject = decodeWords(cleanHeader(headers.get("subject")));
        String date = cleanHeader(headers.get("date"));
        if (from.isEmpty()) from = "Unknown sender";
        if (subject.isEmpty()) subject = "(no subject)";
        String text = extractText(headers, body);
        if (text.length() > 4000) text = text.substring(0, 4000) + "...";
        return new Mail(from, subject, date, text);
    }

    private static Map<String, String> parseHeaders(String head) {
        Map<String, String> h = new LinkedHashMap<>();
        String[] lines = head.split("\r?\n");
        String key = null;
        StringBuilder val = null;
        for (String line : lines) {
            if ((line.startsWith(" ") || line.startsWith("\t")) && key != null) {
                val.append(' ').append(line.trim());
            } else {
                if (key != null && val != null) h.put(key, val.toString());
                int p = line.indexOf(':');
                if (p > 0) {
                    key = line.substring(0, p).trim().toLowerCase(Locale.ROOT);
                    val = new StringBuilder(line.substring(p + 1).trim());
                } else { key = null; val = null; }
            }
        }
        if (key != null && val != null) h.put(key, val.toString());
        return h;
    }

    private static String cleanHeader(String v) {
        if (v == null) return "";
        return v.replaceAll("[\\r\\n\\t]+", " ").trim();
    }

    static String decodeWords(String s) {
        if (s == null || !s.contains("=?")) return s == null ? "" : s;
        Matcher m = Pattern.compile("=\\?([^?]+)\\?([bBqQ])\\?([^?]*)\\?=").matcher(s);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            try {
                String cs = m.group(1).split("\\*")[0];
                Charset charset;
                try { charset = Charset.forName(cs); } catch (Exception e) { charset = StandardCharsets.UTF_8; }
                byte[] bytes;
                if ("b".equalsIgnoreCase(m.group(2))) bytes = Base64.getDecoder().decode(m.group(3));
                else bytes = decodeQ(m.group(3)).getBytes(StandardCharsets.ISO_8859_1);
                m.appendReplacement(sb, Matcher.quoteReplacement(new String(bytes, charset)));
            } catch (Exception e) {
                m.appendReplacement(sb, Matcher.quoteReplacement(m.group(0)));
            }
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static String decodeQ(String s) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch == '_') out.write(' ');
            else if (ch == '=' && i + 2 < s.length()) {
                try { out.write(Integer.parseInt(s.substring(i + 1, i + 3), 16)); i += 2; }
                catch (Exception e) { out.write('='); }
            } else out.write((byte) ch);
        }
        return new String(out.toByteArray(), StandardCharsets.ISO_8859_1);
    }

    private static String extractText(Map<String, String> headers, byte[] body) {
        String ctype = headers.get("content-type");
        if (ctype == null) ctype = "text/plain; charset=utf-8";
        String low = ctype.toLowerCase(Locale.ROOT);
        if (low.startsWith("multipart/")) {
            Matcher bm = Pattern.compile("boundary=\"?([^\";]+)\"?").matcher(ctype);
            if (bm.find()) {
                String boundary = bm.group(1).trim();
                String raw = new String(body, StandardCharsets.ISO_8859_1);
                String[] parts = raw.split("--" + Pattern.quote(boundary));
                String html = null;
                for (String part : parts) {
                    if (part.startsWith("--") || part.trim().isEmpty()) continue;
                    int split = part.indexOf("\r\n\r\n");
                    int sepLen = 4;
                    if (split < 0) { split = part.indexOf("\n\n"); sepLen = 2; }
                    if (split < 0) continue;
                    Map<String, String> ph = parseHeaders(part.substring(0, split));
                    byte[] pb = part.substring(split + sepLen).getBytes(StandardCharsets.ISO_8859_1);
                    String pct = ph.get("content-type") == null ? "text/plain" : ph.get("content-type").toLowerCase(Locale.ROOT);
                    String disp = ph.get("content-disposition") == null ? "" : ph.get("content-disposition").toLowerCase(Locale.ROOT);
                    if (disp.startsWith("attachment")) continue;
                    if (pct.startsWith("multipart/")) {
                        String inner = extractText(ph, pb);
                        if (inner != null && !inner.isEmpty() && !inner.trim().isEmpty()) return cleanup(inner);
                    } else if (pct.startsWith("text/plain")) {
                        String t = cleanup(decodeBody(pb, ph, pct));
                        if (!t.isEmpty()) return t;
                    } else if (pct.startsWith("text/html") && html == null) {
                        html = stripHtml(decodeBody(pb, ph, ctype));
                    }
                }
                if (html != null) return cleanup(html);
            }
        }
        String text = decodeBody(body, headers, ctype);
        if (low.startsWith("text/html")) text = stripHtml(text);
        return cleanup(text);
    }

    private static String decodeBody(byte[] body, Map<String, String> headers, String ctype) {
        String enc = headers.get("content-transfer-encoding");
        enc = enc == null ? "" : enc.trim().toLowerCase(Locale.ROOT);
        byte[] bytes = body;
        try {
            if (enc.startsWith("base64")) {
                bytes = Base64.getMimeDecoder().decode(new String(body, StandardCharsets.ISO_8859_1));
            } else if (enc.startsWith("quoted-printable")) {
                bytes = decodeQuotedPrintable(body);
            }
        } catch (Exception ignored) {}
        Charset cs = StandardCharsets.UTF_8;
        if (ctype != null) {
            Matcher m = Pattern.compile("charset=\"?([^\";\\s]+)\"?").matcher(ctype.toLowerCase(Locale.ROOT));
            if (m.find()) {
                try { cs = Charset.forName(m.group(1)); } catch (Exception e) { cs = StandardCharsets.UTF_8; }
            }
        }
        return new String(bytes, cs);
    }

    private static byte[] decodeQuotedPrintable(byte[] in) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int i = 0; i < in.length; i++) {
            int b = in[i] & 0xff;
            if (b == '=') {
                if (i + 2 < in.length && in[i + 1] == '\r' && in[i + 2] == '\n') { i += 2; continue; }
                if (i + 1 < in.length && in[i + 1] == '\n') { i += 1; continue; }
                if (i + 2 < in.length) {
                    try {
                        out.write(Integer.parseInt("" + (char) in[i + 1] + (char) in[i + 2], 16));
                        i += 2; continue;
                    } catch (Exception ignored) {}
                }
            }
            out.write(b);
        }
        return out.toByteArray();
    }

    static String stripHtml(String html) {
        if (html == null) return "";
        String s = html.replaceAll("(?is)<script[^>]*>.*?</script>", " ")
            .replaceAll("(?is)<style[^>]*>.*?</style>", " ")
            .replaceAll("(?i)<br\\s*/?>", "\n")
            .replaceAll("(?i)</(p|div|tr|li|h[1-6])>", "\n")
            .replaceAll("(?s)<[^>]+>", " ")
            .replace("&nbsp;", " ").replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
            .replace("&quot;", "\"").replace("&#39;", "'").replace("&apos;", "'");
        return cleanup(s);
    }

    private static String cleanup(String s) {
        if (s == null) return "";
        String out = s.replace("\r\n", "\n").replace('\r', '\n');
        out = out.replaceAll("[ \\t]+", " ").replaceAll("\\n{3,}", "\n\n").trim();
        return out;
    }

    private static final class Conn {
        final InputStream in;
        final OutputStream out;
        Conn(Socket s) throws IOException { in = s.getInputStream(); out = s.getOutputStream(); }
        String readLine() throws IOException {
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            int ch;
            boolean any = false;
            while ((ch = in.read()) != -1) {
                any = true;
                if (ch == '\n') break;
                if (ch != '\r') b.write(ch);
            }
            if (!any) return null;
            return new String(b.toByteArray(), StandardCharsets.ISO_8859_1);
        }
        void write(String tag, String cmd) throws IOException {
            out.write((tag + " " + cmd + "\r\n").getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
        }
        String command(String tag, String cmd) throws IOException {
            write(tag, cmd);
            while (true) {
                String line = readLine();
                if (line == null) throw new EOFException("Connection closed.");
                if (line.startsWith(tag + " ")) return line;
            }
        }
        byte[] readLimited(int n, int keep) throws IOException {
            ByteArrayOutputStream b = new ByteArrayOutputStream(Math.min(n, keep));
            int left = n;
            byte[] buf = new byte[8192];
            while (left > 0) {
                int r = in.read(buf, 0, Math.min(buf.length, left));
                if (r < 0) throw new EOFException("Connection closed.");
                if (b.size() < keep) {
                    int take = Math.min(r, keep - b.size());
                    b.write(buf, 0, take);
                }
                left -= r;
            }
            return b.toByteArray();
        }
    }
}
