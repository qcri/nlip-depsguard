import qrcode

img = qrcode.make("https://example.com")
img.save("qr.png")
print("Saved QR code to qr.png")
