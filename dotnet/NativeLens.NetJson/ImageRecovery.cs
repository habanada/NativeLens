// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
namespace NativeLens.NetJson;

// Bitmap steganography: the payload is stored in the pixels of an image and the code reads them back in a loop. The loop is
// not emulated; instead the pixel bytes of a BMP are rebuilt in the usual channel orders and each candidate is checked like
// any hidden payload (also behind a 4 or 8 byte length header). Only uncompressed 24 and 32 bit BMP files are read here
// (a PNG needs a decoder; its pixels are not rebuilt).
static class ImageRecovery
{
    public static IEnumerable<(string Description, byte[] Data)> Candidates(byte[] image)
    {
        if (image.Length < 54 || image[0] != 'B' || image[1] != 'M') yield break;
        int dataAt = BitConverter.ToInt32(image, 10);
        int width = BitConverter.ToInt32(image, 18), rawHeight = BitConverter.ToInt32(image, 22);
        int bits = BitConverter.ToInt16(image, 28), compression = BitConverter.ToInt32(image, 30);
        if (compression != 0 || bits is not (24 or 32) || width <= 0 || width > 16384 || rawHeight == 0 || Math.Abs((long)rawHeight) > 16384) yield break;
        int height = Math.Abs(rawHeight);
        bool bottomUp = rawHeight > 0;
        int bytesPerPixel = bits / 8, stride = (width * bits + 31) / 32 * 4;
        if (dataAt < 0 || (long)dataAt + (long)stride * height > image.Length) yield break;

        int count = width * height;
        var blue = new byte[count]; var green = new byte[count]; var red = new byte[count];
        for (int y = 0; y < height; y++)
        {
            int row = bottomUp ? height - 1 - y : y;
            for (int x = 0; x < width; x++)
            {
                int at = dataAt + row * stride + x * bytesPerPixel;
                int index = y * width + x;      // top-down, left to right, the order of GetPixel loops
                blue[index] = image[at]; green[index] = image[at + 1]; red[index] = image[at + 2];
            }
        }

        byte[] Interleave(byte first, int a, int b, int c)
        {
            var channels = new[] { red, green, blue };
            var result = new byte[count * 3];
            for (int i = 0; i < count; i++)
            {
                result[i * 3] = channels[a][i]; result[i * 3 + 1] = channels[b][i]; result[i * 3 + 2] = channels[c][i];
            }
            return result;
        }

        yield return ("R, G, B per pixel", Interleave(0, 0, 1, 2));
        yield return ("B, G, R per pixel", Interleave(0, 2, 1, 0));
        yield return ("red channel only", red);
        yield return ("green channel only", green);
        yield return ("blue channel only", blue);
    }

    public static PayloadHit? Recover(byte[] image, out string how)
    {
        how = "";
        foreach (var (description, data) in Candidates(image))
            foreach (int skip in new[] { 0, 4, 8 })
            {
                if (data.Length <= 64 + skip) continue;
                var hit = Payloads.Inspect(data.AsSpan(skip));
                if (hit == null) continue;
                how = description + (skip > 0 ? $" behind a {skip} byte header" : "");
                return hit;
            }
        return null;
    }
}
