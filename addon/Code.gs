/**
 * Hold for Gmail. Open an email and press Check with Hold.
 * Set the script properties HOLD_URL and HOLD_API_KEY in Apps Script.
 */
function onHomepage(e) {
  return buildCard("Hold", null, "Open any email in Gmail. Click the Hold H icon on the right side. Then click Check with Hold. Hold will show HOLD, CHECK or OK and the reasons.");
}

function onGmailMessage(e) {
  var message = getMessage(e);
  var subject = message.getSubject() || "(no subject)";
  return buildCard(subject, null, "Click Check with Hold below. Hold reads this email, its headers and any QR image inside, then shows the verdict and the reasons.");
}

function onCheckPress(e) {
  var message = getMessage(e);
  var props = PropertiesService.getScriptProperties();
  var url = props.getProperty("HOLD_URL");
  var key = props.getProperty("HOLD_API_KEY");
  if (!url || !key) {
    return buildCard(message.getSubject() || "(no subject)", null, "Set HOLD_URL and HOLD_API_KEY in Script properties first.");
  }
  var raw = message.getRawContent();
  var response = UrlFetchApp.fetch(url.replace(/\/$/, "") + "/api/v1/check", {
    method: "post",
    contentType: "application/json",
    headers: { "X-Api-Key": key },
    payload: JSON.stringify({ raw: raw }),
    muteHttpExceptions: true
  });
  var body;
  try {
    body = JSON.parse(response.getContentText());
  } catch (err) {
    return buildCard(message.getSubject() || "(no subject)", null, "Hold did not answer. Try again.");
  }
  if (response.getResponseCode() !== 200) {
    return buildCard(message.getSubject() || "(no subject)", null, body.detail || "Hold refused the request.");
  }
  return buildCard(message.getSubject() || "(no subject)", body, body.summary.join(" "));
}

function getMessage(e) {
  var accessToken = e.gmail.accessToken;
  GmailApp.setCurrentMessageAccessToken(accessToken);
  return GmailApp.getMessageById(e.gmail.messageId);
}

function buildCard(subject, result, line) {
  var header = CardService.newCardHeader()
    .setTitle(result ? result.verdict + " - " + subject : "Hold - " + subject);
  var section = CardService.newCardSection().addWidget(CardService.newTextParagraph().setText(line));
  if (result) {
    result.findings.forEach(function (f) {
      section.addWidget(CardService.newTextParagraph().setText("[" + f.severity.toUpperCase() + "] " + f.title + " - " + f.detail));
    });
    section.addWidget(CardService.newTextButton().setText("Open case and PDFs")
      .setOpenLink(CardService.newOpenLink().setUrl("https://hold-woad.vercel.app/case/" + result.case_id)));
  }
  var action = CardService.newAction().setFunctionName("onCheckPress");
  section.addWidget(CardService.newTextButton().setText("Check with Hold").setOnClickAction(action));
  return CardService.newCardBuilder().setHeader(header).addSection(section).build();
}
