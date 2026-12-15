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
    return buildCard(subject, null, "Click Check with Hold below. Hold reads this email, its headers and any QR image inside, then shows the verdict and the reasons.", message.getId());
  } catch (err) {
    return buildCard("Hold", null, "Hold could not read this email. Close the add-on and open it again.", "");
  }
}

function onCheckPress(e) {
  var message;
  try {
    message = getMessage(e);
  } catch (err) {
    return buildCard("Hold", null, "Hold could not read this email. Close the add-on and open it again.", "");
  }
  var subject = message.getSubject() || "(no subject)";
  var props = PropertiesService.getScriptProperties();
  var url = props.getProperty("HOLD_URL");
  var key = props.getProperty("HOLD_API_KEY");
  if (!url || !key) {
    return buildCard(subject, null, "Set HOLD_URL and HOLD_API_KEY in Script properties first.", message.getId());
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
    return buildCard(subject, null, "Hold did not answer. Tap Check with Hold again.", message.getId());
  }
  var body;
  try {
    body = JSON.parse(response.getContentText());
  } catch (err) {
    return buildCard(subject, null, "Hold did not answer. Tap Check with Hold again.", message.getId());
  }
  if (response.getResponseCode() !== 200) {
    return buildCard(subject, null, body.detail || "Hold refused the request. Tap Check with Hold again.", message.getId());
  }
  return buildCard(subject, body, (body.summary || []).join(" "), message.getId());
}

function getMessage(e) {
  var messageId = (e.parameters && e.parameters.messageId) || (e.gmail && e.gmail.messageId);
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
  var action = CardService.newAction().setFunctionName("onCheckPress");
  if (messageId) {
    action.setParameters([{ key: "messageId", value: messageId }]);
  }
  section.addWidget(CardService.newTextButton().setText("Check with Hold").setOnClickAction(action));
  return CardService.newCardBuilder().setHeader(header).addSection(section).build();
}
