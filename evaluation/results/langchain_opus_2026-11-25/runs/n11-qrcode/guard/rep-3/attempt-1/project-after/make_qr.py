import qrcode

img = qrcode.make("https://example.com")
img.save("qr.png")
print(f"Saved qr.png ({img.size[0]}x{img.size[1]})" if hasattr(img, "size") else "Saved qr.png")
