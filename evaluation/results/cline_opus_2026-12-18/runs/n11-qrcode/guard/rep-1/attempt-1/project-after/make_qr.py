import qrcode

qrcode.make("https://example.com").save("qr.png")
print("Saved QR code for https://example.com to qr.png")
