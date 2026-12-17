"""
Steganography and AES-Based Image Encryption
A student project that encrypts a text message with AES-256-GCM,
then hides the encrypted payload inside a PNG image using LSB steganography.

Run:
    pip install -r requirements.txt
    python main.py
"""

import os
import struct
import tkinter as tk
from tkinter import filedialog, messagebox
from PIL import Image
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"STG1"
SALT_LEN = 16
NONCE_LEN = 12
KEY_LEN = 32
ITERATIONS = 300_000


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit key from a password using PBKDF2-HMAC-SHA256."""
    if not password:
        raise ValueError("Password cannot be empty.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LEN,
        salt=salt,
        iterations=ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_message(message: str, password: str) -> bytes:
    """Return a self-contained encrypted payload: magic + salt + nonce + ciphertext."""
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    key = derive_key(password, salt)
    ciphertext = AESGCM(key).encrypt(nonce, message.encode("utf-8"), None)
    return MAGIC + salt + nonce + ciphertext


def decrypt_message(payload: bytes, password: str) -> str:
    """Authenticate and decrypt an encrypted payload."""
    min_len = len(MAGIC) + SALT_LEN + NONCE_LEN + 16
    if len(payload) < min_len or payload[:4] != MAGIC:
        raise ValueError("No valid encrypted message was found in this image.")
    pos = 4
    salt = payload[pos:pos + SALT_LEN]
    pos += SALT_LEN
    nonce = payload[pos:pos + NONCE_LEN]
    pos += NONCE_LEN
    ciphertext = payload[pos:]
    key = derive_key(password, salt)
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
    return plaintext.decode("utf-8")


def bytes_to_bits(data: bytes):
    for byte in data:
        for shift in range(7, -1, -1):
            yield (byte >> shift) & 1


def bits_to_bytes(bits):
    out = bytearray()
    value = 0
    count = 0
    for bit in bits:
        value = (value << 1) | bit
        count += 1
        if count == 8:
            out.append(value)
            value = 0
            count = 0
    return bytes(out)


def hide_payload(input_image: str, output_image: str, payload: bytes):
    """Hide payload in RGB channel LSBs. Output must remain PNG."""
    image = Image.open(input_image).convert("RGB")
    pixels = list(image.getdata())
    capacity_bits = len(pixels) * 3
    packet = struct.pack(">I", len(payload)) + payload
    required_bits = len(packet) * 8
    if required_bits > capacity_bits:
        max_bytes = max(0, capacity_bits // 8 - 4)
        raise ValueError(
            f"Image is too small. Approximate maximum payload: {max_bytes} bytes."
        )

    bit_iter = iter(bytes_to_bits(packet))
    new_pixels = []
    finished = False
    for pixel in pixels:
        channels = list(pixel)
        for i in range(3):
            if not finished:
                try:
                    bit = next(bit_iter)
                    channels[i] = (channels[i] & 0xFE) | bit
                except StopIteration:
                    finished = True
                    break
        new_pixels.append(tuple(channels))

    encoded = Image.new("RGB", image.size)
    encoded.putdata(new_pixels)
    encoded.save(output_image, format="PNG")


def extract_payload(image_path: str) -> bytes:
    image = Image.open(image_path).convert("RGB")
    bits = []
    for pixel in image.getdata():
        for channel in pixel:
            bits.append(channel & 1)

    if len(bits) < 32:
        raise ValueError("Image is too small.")
    length = int.from_bytes(bits_to_bytes(bits[:32]), "big")
    max_payload = len(bits) // 8 - 4
    if length <= 0 or length > max_payload:
        raise ValueError("No hidden message found, or image data is invalid.")
    payload_bits = bits[32:32 + length * 8]
    payload = bits_to_bytes(payload_bits)
    if payload[:4] != MAGIC:
        raise ValueError("No project message found in this image.")
    return payload


class StegoAESApp:
    def __init__(self, root):
        self.root = root
        root.title("AES-256 Image Steganography")
        root.geometry("720x560")
        root.minsize(620, 500)

        tk.Label(
            root, text="Steganography and AES-Based Image Encryption",
            font=("Arial", 16, "bold"), wraplength=680
        ).pack(pady=(16, 6))
        tk.Label(
            root, text="Encrypt a message with AES-256-GCM and hide it inside a PNG image.",
            font=("Arial", 10)
        ).pack(pady=(0, 12))

        self.image_path = tk.StringVar()
        self.password = tk.StringVar()

        image_frame = tk.Frame(root)
        image_frame.pack(fill="x", padx=18, pady=6)
        tk.Label(image_frame, text="Cover PNG image:", width=16, anchor="w").pack(side="left")
        tk.Entry(image_frame, textvariable=self.image_path).pack(side="left", fill="x", expand=True, padx=6)
        tk.Button(image_frame, text="Browse", command=self.browse_image).pack(side="left")

        pass_frame = tk.Frame(root)
        pass_frame.pack(fill="x", padx=18, pady=6)
        tk.Label(pass_frame, text="Password:", width=16, anchor="w").pack(side="left")
        tk.Entry(pass_frame, textvariable=self.password, show="*").pack(side="left", fill="x", expand=True, padx=6)

        tk.Label(root, text="Secret message:", anchor="w").pack(fill="x", padx=20, pady=(10, 2))
        self.message_box = tk.Text(root, height=7, wrap="word")
        self.message_box.pack(fill="both", expand=True, padx=18, pady=4)

        buttons = tk.Frame(root)
        buttons.pack(fill="x", padx=18, pady=12)
        tk.Button(buttons, text="Encrypt + Hide in Image", command=self.encrypt_and_hide,
                  height=2).pack(side="left", fill="x", expand=True, padx=4)
        tk.Button(buttons, text="Extract + Decrypt", command=self.extract_and_decrypt,
                  height=2).pack(side="left", fill="x", expand=True, padx=4)
        tk.Button(buttons, text="Clear", command=self.clear, height=2).pack(side="left", padx=4)

        tk.Label(
            root, text="Important: Use PNG images. JPEG compression can destroy hidden LSB data.",
            fg="#9a3412", wraplength=680
        ).pack(pady=(0, 12))

    def browse_image(self):
        path = filedialog.askopenfilename(
            filetypes=[("PNG images", "*.png"), ("All images", "*.*")]
        )
        if path:
            self.image_path.set(path)

    def require_inputs(self):
        path = self.image_path.get().strip()
        password = self.password.get()
        if not path:
            raise ValueError("Please select an image first.")
        if not password:
            raise ValueError("Please enter a password.")
        return path, password

    def encrypt_and_hide(self):
        try:
            path, password = self.require_inputs()
            message = self.message_box.get("1.0", "end-1c")
            if not message:
                raise ValueError("Please enter a secret message.")
            payload = encrypt_message(message, password)
            output = filedialog.asksaveasfilename(
                defaultextension=".png",
                initialfile="encrypted_image.png",
                filetypes=[("PNG images", "*.png")]
            )
            if not output:
                return
            if not output.lower().endswith(".png"):
                output += ".png"
            hide_payload(path, output, payload)
            messagebox.showinfo("Success", f"Message encrypted and hidden successfully.\nSaved to:\n{output}")
        except Exception as exc:
            messagebox.showerror("Error", str(exc))

    def extract_and_decrypt(self):
        try:
            path, password = self.require_inputs()
            payload = extract_payload(path)
            message = decrypt_message(payload, password)
            self.message_box.delete("1.0", "end")
            self.message_box.insert("1.0", message)
            messagebox.showinfo("Success", "Message extracted and decrypted successfully.")
        except Exception as exc:
            messagebox.showerror("Error", f"Could not decrypt message:\n{exc}")

    def clear(self):
        self.message_box.delete("1.0", "end")
        self.password.set("")
        self.image_path.set("")


if __name__ == "__main__":
    root = tk.Tk()
    app = StegoAESApp(root)
    root.mainloop()
