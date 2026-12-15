import online.eagleeye.holdphone.ScamText;
public class ScamTextTest {
    static int fail = 0;
    static void check(String name, String text, String kind, String phone, String expect) {
        ScamText.Result r = ScamText.analyze(text, kind, phone);
        boolean ok = expect.equals(r.verdict);
        if (!ok) fail++;
        System.out.println((ok ? "PASS " : "FAIL ") + name + " -> " + r.verdict + " (want " + expect + ")");
    }
    public static void main(String[] args) {
        check("legit_otp", "Your verification code is 482913. Do not share it with anyone.", "sms", "", "OK");
        check("legit_otp2", "482913 is your OTP. Never share this code with anyone, including staff.", "sms", "", "OK");
        check("legit_bank_alert", "Alert: A debit of NGN 12,500 was made on your account ending 1234 at Shoprite. If this was not you, call 0700 000 0000.", "sms", "", "OK");
        check("legit_delivery", "Your parcel will arrive tomorrow between 9 and 11 am. Reply STOP to opt out.", "sms", "", "OK");
        check("legit_invoice_call", "Hello, this is Tunde from Acme Supplies. The invoice for 850,000 naira is due on Friday. Please confirm if you received it by email.", "call", "", "OK");
        check("legit_interview", "Hello Emmanuel, this is Grace from HR. We want to invite you for an interview on Friday at 11 am. Can you come?", "call", "", "OK");
        check("scam_otp_call", "Hello sir, I am calling from your bank. Your account will be blocked today. Read the 6-digit code we sent to your phone now so I can resolve it.", "call", "08030000000", "HOLD");
        check("scam_transcript2", "Good morning, am I speaking with Mr Awoyo? I am from the bank customer care. There is a fraud transfer of 45,000 naira on your account. To reverse it, I need you to give me the four digits sent to your phone now. Do not tell anyone, it is a bank secret.", "call", "", "HOLD");
        check("scam_card", "Hello, this is the fraud team. Please tell me the last four digits of your card and the CVV so I can block the transaction.", "call", "", "HOLD");
        check("scam_remote", "This is the bank fraud team. Download AnyDesk and give me the code so I can check your account.", "call", "", "HOLD");
        check("scam_safe_account", "Your account is under investigation. Transfer your balance to a safe account now to protect your money.", "call", "", "HOLD");
        check("scam_gift", "You won a prize! Buy a Google Play gift card and send the code to claim your delivery.", "sms", "", "HOLD");
        check("scam_crypto", "Invest with us and get guaranteed 30% profit. Send USDT to this wallet today.", "sms", "", "HOLD");
        check("scam_prize_fee", "Congratulations, you were selected for a lottery prize. Pay the delivery fee to claim your package.", "sms", "", "HOLD");
        check("scam_short_link", "Your NEPA bill is overdue. Click https://bit.ly/abc123 to pay now or face disconnection.", "sms", "", "CHECK");
        check("scam_call_back", "Your bank account is blocked. Call this number 0809 123 4567 to reactivate your account.", "sms", "", "CHECK");
        check("clean", "You have 4 new messages on your MTN line.", "sms", "", "OK");
        if (fail > 0) { System.out.println("FAILED: " + fail); System.exit(1); }
        System.out.println("ALL PASS");
    }
}
