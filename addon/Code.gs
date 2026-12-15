/**
 * Hold for Gmail. Open an email and press Check with Hold.
 * Set the script properties HOLD_URL and HOLD_API_KEY in Apps Script.
 */
function onHomepage(e) {
  return buildCard("Hold", null, "Open any email in Gmail. Click the Hold H icon on the right side. Then click Check with Hold. Hold will show HOLD, CHECK or OK and the reasons.", "");
}

function onGmailMessage(e) {
  try {
    var message = getMessage(e);
    var subject = message.getSubject() || "(no subject)";
    var cached = getCachedResult(message.getId());
    if (cached) {
      return buildCard(subject, cached, (cached.summary || []).join(" "), message.getId());
    }
    return buildCard(subject, null, "Click Check with Hold below. Hold reads this email, its headers and any file inside, then shows the verdict and the reasons.", message.getId());
  } catch (err) {
    return buildCard("Hold", null, "Hold could not read this email. Close the add-on and open it again.", "");
  }
}

function cacheKey(messageId) {
  return "hold_result_" + String(messageId || "").slice(-80);
}

function getCachedResult(messageId) {
  if (!messageId) return null;
  try {
    var raw = CacheService.getUserCache().get(cacheKey(messageId));
    return raw ? JSON.parse(raw) : null;
  } catch (err) {
    return null;
  }
}

function putCachedResult(messageId, result) {
  if (!messageId || !result) return;
  try {
    CacheService.getUserCache().put(cacheKey(messageId), JSON.stringify(result), 1800);
  } catch (err) {}
}

function onCheckPress(e) {
  Logger.log("Hold onCheckPress started");
  var message;
  try {
    message = getMessage(e);
  } catch (err) {
    Logger.log("Hold onCheckPress getMessage error: " + err);
    return buildCard("Hold", null, "Hold could not read this email. Close the add-on and open it again.", "");
  }
  var messageId = message.getId();
  var subject = message.getSubject() || "(no subject)";
  var props = PropertiesService.getScriptProperties();
  var url = props.getProperty("HOLD_URL");
  var key = props.getProperty("HOLD_API_KEY");
  if (!url || !key) {
    return buildCard(subject, null, "Set HOLD_URL and HOLD_API_KEY in Script properties first.", messageId);
  }
  var raw = message.getRawContent();
  var response;
  try {
    response = UrlFetchApp.fetch(url.replace(/\/$/, "") + "/api/v1/check", {
      method: "post",
      contentType: "application/json",
      headers: { "X-Api-Key": key, "Accept": "application/json" },
      payload: JSON.stringify({ raw: raw }),
      muteHttpExceptions: true
    });
  } catch (err) {
    Logger.log("Hold onCheckPress fetch error: " + err);
    return buildCard(subject, null, "Hold did not answer. Tap Check with Hold again.", messageId);
  }
  var body;
  try {
    body = JSON.parse(response.getContentText());
  } catch (err) {
    Logger.log("Hold onCheckPress parse error: " + err);
    return buildCard(subject, null, "Hold did not answer. Tap Check with Hold again.", messageId);
  }
  if (response.getResponseCode() !== 200) {
    Logger.log("Hold onCheckPress status " + response.getResponseCode() + " " + response.getContentText().slice(0, 200));
    return buildCard(subject, null, body.detail || "Hold refused the request. Tap Check with Hold again.", messageId);
  }
  Logger.log("Hold onCheckPress verdict=" + body.verdict + " score=" + body.score + " case=" + body.case_id);
  putCachedResult(messageId, body);
  return buildCard(subject, body, (body.summary || []).join(" "), messageId);
}

function getMessage(e) {
  var messageId = (e.parameters && e.parameters.messageId) || (e.gmail && e.gmail.messageId);
  if (Array.isArray(messageId)) messageId = messageId[0];
  if (e.gmail && e.gmail.accessToken) {
    GmailApp.setCurrentMessageAccessToken(e.gmail.accessToken);
  }
  if (!messageId) {
    throw new Error("No message id");
  }
  return GmailApp.getMessageById(messageId);
}

function buildCard(subject, result, line, messageId) {
  var header = CardService.newCardHeader()
    .setTitle(result ? result.verdict + " - " + subject : "Hold - " + subject);
  var section = CardService.newCardSection().addWidget(CardService.newTextParagraph().setText(line));
  if (result) {
    (result.findings || []).forEach(function (f) {
      section.addWidget(CardService.newTextParagraph().setText("[" + f.severity.toUpperCase() + "] " + f.title + " - " + f.detail));
    });
    section.addWidget(CardService.newTextButton().setText("Open case and PDFs")
      .setOpenLink(CardService.newOpenLink().setUrl("https://hold-woad.vercel.app/case/" + result.case_id)));
  }
  var action = CardService.newAction()
    .setFunctionName("onCheckPress")
    .setLoadIndicator(CardService.LoadIndicator.SPINNER);
  if (messageId) {
    action.setParameters({ messageId: String(messageId) });
  }
  section.addWidget(CardService.newTextButton().setText("Check with Hold").setOnClickAction(action));
  return CardService.newCardBuilder().setHeader(header).addSection(section).build();
}

/**
 * Inbox watch: check new unread Gmail messages every minute and send an
 * alert email when Hold returns HOLD or CHECK.
 * Run installInboxWatch() once from the Apps Script editor.
 */
function installInboxWatch() {
  var triggers = ScriptApp.getProjectTriggers();
  triggers.forEach(function (t) {
    if (t.getHandlerFunction() === "scanInbox") ScriptApp.deleteTrigger(t);
  });
  ScriptApp.newTrigger("scanInbox").timeBased().everyMinutes(1).create();
  var props = PropertiesService.getScriptProperties();
  props.setProperty("HOLD_INBOX_LAST_SCAN", String(Date.now()));
  props.deleteProperty("HOLD_INBOX_SEEN_IDS");
  return "Hold inbox watch is active. It runs every minute.";
}

function stopInboxWatch() {
  ScriptApp.getProjectTriggers().forEach(function (t) {
    if (t.getHandlerFunction() === "scanInbox") ScriptApp.deleteTrigger(t);
  });
  return "Hold inbox watch stopped.";
}

function inboxWatchStatus() {
  var n = 0;
  ScriptApp.getProjectTriggers().forEach(function (t) {
    if (t.getHandlerFunction() === "scanInbox") n++;
  });
  return n > 0 ? "Hold inbox watch is active." : "Hold inbox watch is not active.";
}

function scanInbox() {
  var props = PropertiesService.getScriptProperties();
  var url = props.getProperty("HOLD_URL");
  var key = props.getProperty("HOLD_API_KEY");
  var brevoKey = props.getProperty("HOLD_BREVO_API_KEY") || "";
  if (!url || !key) return;
  var now = Date.now();
  var last = parseInt(props.getProperty("HOLD_INBOX_LAST_SCAN") || String(now - 60000), 10);
  var cutoff = last - 60000;
  var seen = {};
  try {
    JSON.parse(props.getProperty("HOLD_INBOX_SEEN_IDS") || "[]").forEach(function (id) { seen[id] = true; });
  } catch (err) {}
  var myEmail = props.getProperty("HOLD_INBOX_EMAIL") || "awoyoemmanuel12@gmail.com";
  var threads = GmailApp.search("is:unread newer_than:2d in:anywhere -in:chats", 0, 25);
  threads.forEach(function (thread) {
    thread.getMessages().forEach(function (msg) {
      var id = msg.getId();
      if (seen[id]) return;
      if (msg.getDate().getTime() < cutoff) return;
      var from = msg.getFrom() || "";
      var subject = msg.getSubject() || "(no subject)";
      if (from.indexOf(myEmail) >= 0 || subject.indexOf("[Hold]") === 0) {
        seen[id] = true;
        return;
      }
      var raw = msg.getRawContent();
      var body = null;
      try {
        var resp = UrlFetchApp.fetch(url.replace(/\/$/, "") + "/api/v1/check", {
          method: "post",
          contentType: "application/json",
          headers: { "X-Api-Key": key, "Accept": "application/json" },
          payload: JSON.stringify({ raw: raw, filename: "gmail-inbox.eml" }),
          muteHttpExceptions: true
        });
        body = JSON.parse(resp.getContentText());
      } catch (err) { body = null; }
      if (body) seen[id] = true;
      Logger.log("Hold scan message=" + id + " from=" + from + " subject=" + subject + " verdict=" + (body ? body.verdict : "none") + " case=" + (body ? body.case_id : ""));
      if (body && body.verdict && (body.verdict === "HOLD" || body.verdict === "CHECK")) {
        var summary = (body.summary || []).join(" ");
        var link = "https://hold-woad.vercel.app/case/" + body.case_id;
        var html = "<p><b>" + escapeHoldHtml(body.verdict) + "</b> - score " + escapeHoldHtml(String(body.score || "")) + "/100</p>" +
          "<p>" + escapeHoldHtml(summary) + "</p>" +
          "<p>From: " + escapeHoldHtml(from) + "</p>" +
          "<p><a href=\"" + escapeHoldHtml(link) + "\">Open case and PDFs</a></p>";
        var mailSubject = "[Hold] " + body.verdict + ": " + subject;
        var mailText = summary + "\n\nOpen: " + link;
        var sent = false;
        if (brevoKey) {
          try {
            var br = UrlFetchApp.fetch("https://api.brevo.com/v3/smtp/email", {
              method: "post",
              contentType: "application/json",
              headers: { "api-key": brevoKey, "accept": "application/json" },
              payload: JSON.stringify({
                sender: { name: "Hold", email: "odunayoawoyo@gmail.com" },
                to: [{ email: myEmail }],
                subject: mailSubject,
                textContent: mailText,
                htmlContent: html,
                tags: ["hold-inbox-alert"]
              }),
              muteHttpExceptions: true
            });
            sent = br.getResponseCode() >= 200 && br.getResponseCode() < 300;
            Logger.log("Brevo response code=" + br.getResponseCode() + " body=" + br.getContentText().slice(0, 160));
          } catch (err) { sent = false; Logger.log("Brevo error " + err); }
        }
        if (!sent) {
          MailApp.sendEmail(myEmail, mailSubject, mailText, { htmlBody: html });
        }
        Logger.log("Hold alert " + (sent ? "sent via Brevo" : "sent via Gmail") + " to=" + myEmail + " case=" + body.case_id + " brevoKeyLen=" + brevoKey.length);
      }
    });
  });
  var all = Object.keys(seen);
  if (all.length > 250) all = all.slice(all.length - 250);
  props.setProperty("HOLD_INBOX_SEEN_IDS", JSON.stringify(all));
  props.setProperty("HOLD_INBOX_LAST_SCAN", String(now));
}

function escapeHoldHtml(value) {
  return String(value || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}
