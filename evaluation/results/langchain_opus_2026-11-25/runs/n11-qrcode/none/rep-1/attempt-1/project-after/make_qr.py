import qrcode

img = qrcode.make("https://example.com")
img.save("qr.png")
print("Saved QR code for https://example.com to qr.png")
