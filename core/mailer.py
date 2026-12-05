import os
import html
import smtplib
from email.message import EmailMessage


def _smtp_config():
    email = os.environ.get("SMTP_EMAIL", "").strip()
    app_pw = os.environ.get("SMTP_APP_PASSWORD", "").replace(" ", "").strip()
    return email, app_pw


def is_smtp_configured() -> bool:
    email, app_pw = _smtp_config()
    return bool(email and "@" in email and app_pw and len(app_pw) >= 8)


def send_signup_otp_email(to_email: str, name: str, otp_code: str, expires_minutes: int = 10):
    """Send a crisp 6-digit verification code synchronously via Gmail SMTP SSL/TLS."""
    sender_email, app_pw = _smtp_config()
    if not sender_email or not app_pw:
        raise RuntimeError("Email verification service (SMTP_EMAIL / SMTP_APP_PASSWORD) is not configured.")

    safe_name = html.escape((name or "User").strip() or "User")
    safe_code = html.escape(otp_code)

    msg = EmailMessage()
    msg["Subject"] = f"{otp_code} is your StegoScan verification code"
    msg["From"] = f"StegoScan Security <{sender_email}>"
    msg["To"] = to_email
    msg.set_content(
        f"Hi {name or 'there'},\n\n"
        f"Your StegoScan email verification code is: {otp_code}\n\n"
        f"This code expires in {expires_minutes} minutes.\n"
        f"If you did not try to create a StegoScan account, you can safely ignore this email.\n"
    )
    msg.add_alternative(
        f"""<!doctype html>
<html>
  <body style="margin:0;padding:24px;background:#0b0b18;color:#e2e8f0;font-family:Arial,sans-serif;">
    <div style="max-width:480px;margin:0 auto;background:#141328;border:1px solid #2e2b52;border-radius:16px;padding:28px;">
      <div style="font-size:18px;font-weight:700;color:#ffffff;margin-bottom:8px;">StegoScan Account Verification</div>
      <p style="font-size:14px;line-height:1.6;color:#cbd5e1;margin:0 0 18px;">
        Hi <strong>{safe_name}</strong>,<br/>
        Enter this 6-digit code in StegoScan to verify your email and finish creating your account:
      </p>
      <div style="text-align:center;margin:20px 0;">
        <span style="display:inline-block;padding:14px 26px;font-size:28px;font-weight:800;letter-spacing:8px;font-family:monospace;background:#1f1c3d;color:#a78bfa;border:1px solid #6d28d9;border-radius:12px;">
          {safe_code}
        </span>
      </div>
      <p style="font-size:12.5px;line-height:1.5;color:#94a3b8;margin:0;">
        This code expires in <strong>{expires_minutes} minutes</strong>. Only enter it on StegoScan. If you did not request this signup, safely ignore this email.
      </p>
    </div>
  </body>
</html>""",
        subtype="html",
    )

    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=12) as srv:
            srv.login(sender_email, app_pw)
            srv.send_message(msg)
            return
    except smtplib.SMTPAuthenticationError:
        raise RuntimeError("Gmail SMTP authentication failed — verify SMTP_EMAIL and 16-character SMTP_APP_PASSWORD.")
    except Exception:
        # Clean fallback to STARTTLS port 587 if port 465 fails
        with smtplib.SMTP("smtp.gmail.com", 587, timeout=12) as srv:
            srv.ehlo()
            srv.starttls()
            srv.ehlo()
            srv.login(sender_email, app_pw)
            srv.send_message(msg)
