# Hold for Gmail: install and publish guide

The Gmail add-on opens Hold on the message you are reading. Press **Check with Hold** and it shows HOLD, CHECK or OK with the reasons. The add-on runs on Google Apps Script and calls the Hold service at `https://hold-woad.vercel.app`. The code is in `addon/`.

## What works today

The add-on is installed on my own Gmail account. It reads the opened message, sends it to Hold, and returns the verdict. Open a message, click the Hold icon on the right, then click **Check with Hold**. The inbox watch checks new unread mail every minute and emails me HOLD or CHECK alerts.

## Check Gmail directly on iPhone

Open `https://hold-woad.vercel.app/ios` on iPhone and add it to the Home Screen. Sign in to your workspace. Open **Gmail inbox guard**, type your Gmail address and a 16-letter Google app password, then tap **Connect Gmail**. Hold signs in with IMAP over TLS, checks new unread mail every few minutes and shows HOLD or CHECK alerts inside the Home Screen app. Hold never deletes or moves mail. The app password is stored encrypted and the Disconnect button deletes it. Google Workspace accounts may block app passwords; those accounts can use the Gmail add-on on desktop.

## Install it on your own account

Until the listing is public, an account can use the add-on as a test user.

1. Open the Apps Script project and go to Project Settings.
2. Copy the script ID, open `https://script.google.com/home/projects/<script-id>/edit`, and wait for the editor to load.
3. In Google Cloud, open APIs & Services, OAuth consent screen, then Test users. Add the Gmail address that will use the add-on.
4. In Apps Script, click Deploy, New deployment, choose Add-on, and deploy.
5. In Gmail on a computer, open Settings, Add-ons, Manage add-ons, and install Hold if it is listed. If it is not listed, open the deployment's install link from the OAuth consent screen test setup.
6. Set the script properties `HOLD_URL` and `HOLD_API_KEY` in Apps Script Project Settings if they are not set.

If the add-on shows "Set HOLD_URL and HOLD_API_KEY in Script properties first", those two properties are missing.

## Make it public for ordinary people

Google does not let anyone install an add-on from a zip file. It must be listed in the Google Workspace Marketplace.

1. Open Google Cloud Console for the Apps Script project, then the Google Workspace Marketplace SDK. Enable the SDK.
2. Create the app listing. Paste the listing text below. Set the app visibility to Public, or Unlisted so only people with the link see it.
3. Add the add-on deployment in the SDK configuration. Add the OAuth scopes the script uses.
4. Complete OAuth consent screen verification. The script asks for Gmail read access, which Google marks as a restricted scope. Google usually asks for a privacy policy URL and may require a security assessment.
5. Privacy policy URL: https://hold-woad.vercel.app/privacy
6. Terms or support URL: https://github.com/Ifenuel/hold
7. Submit for review. After Google approves, anyone can install it from the Marketplace page.

Test users can be added while the review is pending. Up to 100 test users.

## Let a company install it for its Workspace domain

A Google Workspace admin can install the add-on for the whole company after the listing exists, or deploy it internally for the domain:

1. Open the Admin console, Apps, Google Workspace Marketplace apps, Add app, and search for Hold.
2. For an internal-only version, the admin can copy the Apps Script project into the company account, deploy it as an add-on, and set the access to the company domain only.
3. Add `HOLD_URL` and `HOLD_API_KEY` to the script properties.

## Marketplace listing text

**Name:** Hold

**Short description:** Check an email for fraud before you trust it. Hold shows the sender, link, file and bank account risks and gives a clear verdict.

**Detailed description:** Hold reads the email you open, its headers, its links and its attachments. It catches fake banks, lookalike domains, fake PDF and Office files, hidden executables, invoice fraud, payment lures and ransom demands. You get OK, CHECK or HOLD with the reasons. Press one button. Nothing is deleted from your mail.

**Permission reasons:**

- Read the opened message: to check the email you clicked on.
- Connect to hold-woad.vercel.app: to send the message to Hold for analysis and bring back the verdict.
- Send email: to alert you when the inbox watch finds a risky message.

**Privacy policy URL:** https://hold-woad.vercel.app/privacy
