# Steganography and AES-Based Image Encryption

## Project idea
The application encrypts a secret text message using **AES-256-GCM**, then hides the encrypted bytes inside the least significant bits (LSB) of the RGB channels of a PNG image. The receiver selects the resulting PNG and enters the same password to extract and decrypt the message.

## Features
- AES-256-GCM authenticated encryption.
- Password-based key derivation with PBKDF2-HMAC-SHA256.
- LSB image steganography using RGB channels.
- Extract and decrypt through a simple Tkinter GUI.
- Error handling for wrong passwords and invalid/too-small images.

## Requirements
- Python 3.9+
- Pillow
- cryptography

Install:
```bash
pip install -r requirements.txt
```

Run:
```bash
python main.py
```

## How to demonstrate
1. Open the application.
2. Select a **PNG** cover image.
3. Enter a password and a short secret message.
4. Click **Encrypt + Hide in Image** and save the new PNG.
5. Select the resulting PNG and enter the same password.
6. Click **Extract + Decrypt**. The original message should appear.
7. Repeat with a wrong password to demonstrate authentication failure.

## Important notes
- Use PNG, not JPEG. JPEG is lossy and can destroy LSB-hidden data.
- Do not edit, resize, compress, or screenshot the encoded PNG before extraction.
- This is an educational prototype, not a production secure messaging product.
- A strong, unique password is important. AES-GCM detects tampering or an incorrect password.

## Project scope
1. Encrypt secret messages using AES-256-GCM.
2. Hide encrypted messages inside digital images using LSB steganography.
3. Extract hidden encrypted messages from images.
4. Decrypt extracted messages to recover the original text.
5. Evaluate image quality and message recovery accuracy.
