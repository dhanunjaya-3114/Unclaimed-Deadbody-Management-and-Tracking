Real SMS OTP Setup

1. Create a Twilio account.
2. In Twilio, open Verify and create a Verify Service.
3. Copy these values into config.py:
TWILIO_ACCOUNT_SID = "your_account_sid"
TWILIO_AUTH_TOKEN = "your_auth_token"
TWILIO_VERIFY_SERVICE_SID = "your_verify_service_sid"
4. Keep OTP_DEV_SHOW_IN_FLASH = False
5. Restart the Flask app.

How it works

- When a user enters their mobile number and clicks Send OTP, the app sends the OTP by SMS using Twilio Verify.
- The OTP entry box appears on the same user login page after Send OTP is pressed.
- The OTP is not shown on the web page.

Important

- Without valid Twilio credentials, OTP SMS will not be sent.
- The app is now set to show an error instead of pretending an OTP was sent when SMS is not configured.
