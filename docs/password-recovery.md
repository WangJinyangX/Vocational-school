# Administrator-assisted password recovery

The application does not verify email or telephone ownership. A migrated phone number is a login alias, not evidence of current possession. Synthetic notices are not a trusted recovery channel. There is no automatic SMS/email recovery.

## User workflow

- On the login page, choose **Forgot password**. Contact a known authorized administrator through an already trusted in-person or organizational identity-verification process. Do not send a password.
- After that independent verification, the administrator signs in normally, selects the correct active student or teacher, confirms identity verification, and reauthenticates with their own current password. The administrator issues a one-time recovery code, to be delivered only to that verified person through the established trusted process. The application does not send external messages.
- Enter the recovery code and a new password in the public recovery form. The code expires after 15 minutes; do not share it. Password rules are the same as registration: at least 12 characters and no more than 72 UTF-8 bytes. After recovery, log in normally using the original username or imported phone alias.
- If no authorized administrator is available, or the administrator's own credentials are unavailable, this self-contained application cannot verify identity for recovery. There is no default credential, automatic recovery, or administrator-reset exception. Use a separately verified operational support process; the application does not implement one.

## Service safeguards

Only an active authenticated administrator may issue a code for an active non-administrator account; the current administrator password and explicit external-verification attestation are required. Codes are random, one-time, bounded in time and bound to the account authentication version. The database stores only the digest and audit metadata. A new issue revokes the previous unused code. Redeeming a code and changing the password happen in one transaction. The original authentication version increases, making existing sessions and any prior recovery codes unusable.

Public recovery does not accept an account name, telephone number or email and does not disclose account existence. Invalid, expired, revoked or already-used codes use the same failure message. Recovery responses are not cacheable. Codes and passwords must not appear in logs, URLs, durable client storage or notifications.

Tests use only synthetic isolated accounts and simulated in-person delivery of the code. No real identity verification, messages or real user credentials are used in acceptance.
