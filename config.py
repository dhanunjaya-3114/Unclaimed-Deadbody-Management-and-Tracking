from dotenv import load_dotenv
load_dotenv()
SECRET_KEY = "gdjlztfnlgmvcgkfi"
SQLALCHEMY_DATABASE_URI = 'sqlite:///deadbodyData.db'
OTP_LENGTH = 6
OTP_TTL_SECONDS = 300
OTP_RESEND_COOLDOWN_SECONDS = 30
OTP_DEV_SHOW_IN_FLASH = False
OTP_WEBHOOK_URL = ""
OTP_WEBHOOK_TOKEN = ""
# Paste your Twilio Verify values below to send real OTP by SMS.
import os
TWILIO_ACCOUNT_SID = os.getenv("TWILIO_ACCOUNT_SID")
TWILIO_AUTH_TOKEN = os.getenv("TWILIO_AUTH_TOKEN")
TWILIO_VERIFY_SERVICE_SID = "VA1a8b6bdc2a1b8eb61e550b10c396004a"
DEFAULT_ADMIN_PHONE = "9999999999"
