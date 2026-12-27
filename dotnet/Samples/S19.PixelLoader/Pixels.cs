// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Drawing;
using System.Reflection;

// Expected: image-to-load-chain (high): resource 'S19.image.bmp' -> Bitmap -> GetPixel -> bytes stored element by element ->
// Assembly.Load. The bitmap carries the harmless test assembly in its pixels. Never called; library.
public static class Pixels
{
    public static Assembly Run()
    {
        using var stream = typeof(Pixels).Assembly.GetManifestResourceStream("S19.image.bmp");
        using var bitmap = new Bitmap(stream);
        var bytes = new byte[4608];
        int n = 0;
        for (int y = 0; y < bitmap.Height; y++)
            for (int x = 0; x < bitmap.Width; x++)
            {
                Color pixel = bitmap.GetPixel(x, y);
                if (n < bytes.Length) bytes[n++] = pixel.R;
                if (n < bytes.Length) bytes[n++] = pixel.G;
                if (n < bytes.Length) bytes[n++] = pixel.B;
            }
        return Assembly.Load(bytes);
    }
}
