# How it works

## 1. Passwords
When someone registers, `generate_password_hash` turns the password into a hash and only the hash is stored. At login, `check_password_hash` compares what they typed with the stored hash. The real password is never saved.

## 2. TOTP (the 6-digit codes)
TOTP means Time-based One-Time Password. The server and the phone share a secret key. Both run the same formula on `secret + current time (in 30-second blocks)` and get the same 6 digits, so the server can check the code without ever talking to the phone.

In `setup_2fa`:
1. `pyotp.random_base32()` makes a new secret.
2. The secret is turned into a QR code the authenticator app can scan.
3. The user types the current code. If `totp.verify(...)` accepts it, the secret is saved and 2FA turns on. This proves the app was set up correctly before we rely on it.

`valid_window=1` accepts the code from one 30-second block before or after, in case the phone clock is a bit off.

## 3. Backup codes
If someone loses their phone, they can use a backup code instead. We make 8 random codes with `secrets.token_hex`, store only their SHA-256 hashes, and mark a code as `used` after it works once.

## 4. The login flow
1. `/login` checks username and password.
2. If 2FA is off, the user is logged in (`session["user_id"]`).
3. If 2FA is on, we only save `pending_user` in the session. The user is not logged in yet.
4. `/verify` checks the code (or a backup code). Only then do we set `user_id`.
5. The pending step expires after 5 minutes.

## 5. Lockout
Each wrong password or wrong code adds 1 to `failed_attempts`. At 5, `locked_until` is set 5 minutes ahead and logins are refused until then. This makes guessing codes impractical.

## 6. Things worth knowing
- `session.clear()` at login gives a fresh session after authenticating.
- Error messages are the same for wrong username and wrong password, so attackers can't tell which usernames exist.
- Check the "Not done yet" list in the README for what a real app would still need.
