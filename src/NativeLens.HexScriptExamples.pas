// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.HexScriptExamples;

// Example scripts for the script menu of the hex editor: what the transformation chain does not carry out (LZMA, bzip2, AES with a key from PBKDF2, AES-GCM, the layout
// of the Remcos settings, Base32, Base58). A script gets the input file as its first argument and writes the result to the file in its second argument; the values to change
// (key, salt, layout) are constants at the top. Python 3 with its standard library; AES needs the package `cryptography` (pip install cryptography), and a script says so when it is missing.

interface

type
  TScriptExample = record
    FileName: string;
    Text: string;
  end;

// The example scripts, in the order of the menu
function ScriptExamples: TArray<TScriptExample>;

implementation

function Example(const AFileName, AText: string): TScriptExample;
begin
  Result.FileName := AFileName;
  Result.Text := AText;
end;

function ScriptExamples: TArray<TScriptExample>;
begin
  Result := [
    Example('xor_ff.py', '''
      # NL: XOR the bytes with FF (an example)
      # The bytes come as the file in the first argument; the result goes to the file in the second argument.
      # The environment tells more: NL_OFFSET (where the bytes start in the file), NL_LENGTH, NL_FILE, NL_CURSOR. What is printed is shown in the window.
      import sys
      data = open(sys.argv[1], "rb").read()
      open(sys.argv[2], "wb").write(bytes(b ^ 0xFF for b in data))
      print("xor with FF:", len(data), "bytes")
      '''),
    Example('lzma_decompress.py', '''
      # NL: decompress LZMA data (the .xz container or the old .lzma container)
      import sys, lzma
      data = open(sys.argv[1], "rb").read()
      out = None
      for name, kwargs in (("xz", {}), ("lzma alone", {"format": lzma.FORMAT_ALONE})):
          try:
              out = lzma.decompress(data, **kwargs)
              print("read as", name)
              break
          except lzma.LZMAError as e:
              print(name, "failed:", e)
      if out is None:
          sys.exit("no LZMA data (the start of 7-Zip and NSIS data has its own header: cut it away first)")
      open(sys.argv[2], "wb").write(out)
      print(len(data), "->", len(out), "bytes")
      '''),
    Example('bzip2_decompress.py', '''
      # NL: decompress bzip2 data (starts with BZh)
      import sys, bz2
      data = open(sys.argv[1], "rb").read()
      out = bz2.decompress(data)
      open(sys.argv[2], "wb").write(out)
      print(len(data), "->", len(out), "bytes")
      '''),
    Example('aes_cbc_pbkdf2.py', '''
      # NL: AES-CBC with a key made by PBKDF2 (the usual layout of .NET programs: Rfc2898DeriveBytes)
      # Change the constants. The data is [IV (16 bytes)] [cipher text]; with IV_IN_FRONT = False the IV is derived from the same password (bytes after the key).
      # Needs the package cryptography (pip install cryptography).
      import sys, hashlib
      PASSWORD = b"change me"            # the master key text of the program
      SALT = bytes.fromhex("0102030405060708")
      ITERATIONS = 50000
      HASH = "sha1"                      # sha1 (Rfc2898DeriveBytes default), sha256, sha512
      KEY_LENGTH = 32                    # 16, 24 or 32
      IV_IN_FRONT = True
      try:
          from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
      except ImportError:
          sys.exit("this script needs the package cryptography: pip install cryptography")
      data = open(sys.argv[1], "rb").read()
      material = hashlib.pbkdf2_hmac(HASH, PASSWORD, SALT, ITERATIONS, KEY_LENGTH + (0 if IV_IN_FRONT else 16))
      key = material[:KEY_LENGTH]
      if IV_IN_FRONT:
          iv, body = data[:16], data[16:]
      else:
          iv, body = material[KEY_LENGTH:], data
      dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
      out = dec.update(body) + dec.finalize()
      pad = out[-1] if out else 0
      if 1 <= pad <= 16 and out.endswith(bytes([pad]) * pad):
          out = out[:-pad]
          print("padding removed:", pad)
      open(sys.argv[2], "wb").write(out)
      print("key", key.hex())
      print(len(data), "->", len(out), "bytes")
      '''),
    Example('aes_gcm.py', '''
      # NL: AES-GCM. The data is [nonce (12 bytes)] [cipher text] [tag (16 bytes)]; the key is a hash or a PBKDF2 result of a text.
      # Change the constants. Needs the package cryptography (pip install cryptography).
      import sys, hashlib
      KEY_TEXT = b"change me"
      KEY_FROM = "md5hex"                # md5 (16 bytes), md5hex (the 32 hex characters as the key), sha256, pbkdf2
      SALT = b"salt"
      ITERATIONS = 10000
      try:
          from cryptography.hazmat.primitives.ciphers.aead import AESGCM
      except ImportError:
          sys.exit("this script needs the package cryptography: pip install cryptography")
      if KEY_FROM == "md5":
          key = hashlib.md5(KEY_TEXT).digest()
      elif KEY_FROM == "md5hex":
          key = hashlib.md5(KEY_TEXT).hexdigest().encode()
      elif KEY_FROM == "sha256":
          key = hashlib.sha256(KEY_TEXT).digest()
      else:
          key = hashlib.pbkdf2_hmac("sha256", KEY_TEXT, SALT, ITERATIONS, 32)
      data = open(sys.argv[1], "rb").read()
      out = AESGCM(key).decrypt(data[:12], data[12:], None)
      open(sys.argv[2], "wb").write(out)
      print("key", key.hex())
      print(len(data), "->", len(out), "bytes")
      '''),
    Example('rc4_length_byte.py', '''
      # NL: RC4 where the data starts with a length byte, then the key, then the encrypted data (the layout of the Remcos settings, resource SETTINGS)
      import sys
      def rc4(key, data):
          s = list(range(256)); j = 0
          for i in range(256):
              j = (j + s[i] + key[i % len(key)]) & 255
              s[i], s[j] = s[j], s[i]
          i = j = 0; out = bytearray()
          for b in data:
              i = (i + 1) & 255; j = (j + s[i]) & 255
              s[i], s[j] = s[j], s[i]
              out.append(b ^ s[(s[i] + s[j]) & 255])
          return bytes(out)
      data = open(sys.argv[1], "rb").read()
      n = data[0]
      key, body = data[1:1 + n], data[1 + n:]
      out = rc4(key, body)
      open(sys.argv[2], "wb").write(out)
      print("key of", n, "bytes:", key.hex())
      print(len(body), "bytes decrypted; the fields are divided by |")
      '''),
    Example('base32_base58.py', '''
      # NL: decode Base32 or Base58 text (the first that gives bytes)
      import sys, base64
      text = open(sys.argv[1], "rb").read().decode("ascii", "ignore").strip()
      def b58(s):
          alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
          n = 0
          for c in s:
              n = n * 58 + alphabet.index(c)
          raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
          return b"\\x00" * (len(s) - len(s.lstrip("1"))) + raw
      out = None
      try:
          out = base64.b32decode(text + "=" * (-len(text) % 8))
          print("read as Base32")
      except Exception:
          try:
              out = b58(text)
              print("read as Base58")
          except Exception:
              sys.exit("neither Base32 nor Base58")
      open(sys.argv[2], "wb").write(out)
      print(len(text), "->", len(out), "bytes")
      ''')
  ];
end;

end.
