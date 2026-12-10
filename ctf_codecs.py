# -*- coding: utf-8 -*-
"""
CTF 编解码核心模块
每个功能函数签名统一为: func(text: str, key: str = "") -> str
通过 @register 装饰器注册到 REGISTRY，供 GUI 自动构建菜单与一键解码使用。
"""
import base64
import hashlib
import binascii
import urllib.parse
import html as html_lib
import string
import re
import codecs
import zlib

# ---------------------------------------------------------------- 注册表 ---
REGISTRY = []  # 每项: dict(category, name, func, kind, need_key)


def register(category, name, kind="decode", need_key=False):
    """注册一个编解码功能。kind: decode/encode/hash/util"""
    def deco(func):
        REGISTRY.append({
            "category": category, "name": name, "func": func,
            "kind": kind, "need_key": need_key,
        })
        return func
    return deco


# ---------------------------------------------------------------- 工具函数 ---
def _s2b(text):
    return text.encode("utf-8", errors="replace")


def _b2s(data):
    return data.decode("utf-8", errors="replace")


def readability(s):
    """给字符串可读性打分，用于一键解码排序。分数越高越可能是真实明文。"""
    if not s:
        return 0.0
    good = 0
    cn = 0
    for c in s:
        o = ord(c)
        if 0x4E00 <= o <= 0x9FFF:
            cn += 1
            good += 1
        elif c in " \n\r\t" or 32 <= o < 127:
            good += 1
    score = good / len(s)
    low = s.lower()
    # 强信号：flag / 花括号 / 中文 / 常见英文单词
    if "flag{" in low or "ctf{" in low:
        score += 2.0
    elif "flag" in low or "ctf" in low:
        score += 1.0
    if cn:
        score += 0.5 + min(cn, 20) * 0.02
    if any(w in low for w in ("the ", "this ", "hello", "congrat",
                              "password", "welcome", "you ", "is ")):
        score += 0.4
    # 惩罚大量控制字符
    ctrl = sum(1 for c in s if ord(c) < 32 and c not in "\n\r\t")
    score -= ctrl / len(s) * 2
    return score


# 一键解码时应忽略的提示性噪声结果
NOISE_PREFIX = ("请在", "转换失败", "未在", "执行出错")



# ================================================================ Base 系列 ===
@register("Base/Rot", "Base64 解码", "decode")
def base64_decode(text, key=""):
    t = re.sub(r"\s+", "", text)
    pad = (-len(t)) % 4
    return _b2s(base64.b64decode(t + "=" * pad))


@register("Base/Rot", "Base64 编码", "encode")
def base64_encode(text, key=""):
    return base64.b64encode(_s2b(text)).decode()


@register("Base/Rot", "Base32 解码", "decode")
def base32_decode(text, key=""):
    t = re.sub(r"\s+", "", text).upper()
    t = re.sub(r"[^A-Z2-7=]", "", t)  # 剔除非法字符
    pad = (-len(t)) % 8
    try:
        return _b2s(base64.b32decode(t + "=" * pad))
    except Exception:
        return ""


@register("Base/Rot", "Base32 编码", "encode")
def base32_encode(text, key=""):
    return base64.b32encode(_s2b(text)).decode()


@register("Base/Rot", "Base16 解码", "decode")
def base16_decode(text, key=""):
    t = re.sub(r"[^0-9a-fA-F]", "", text)
    if len(t) % 2:
        t = t[:-1]
    return _b2s(bytes.fromhex(t))


@register("Base/Rot", "Base16 编码", "encode")
def base16_encode(text, key=""):
    return _s2b(text).hex()


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58_enc(data):
    n = int.from_bytes(data, "big")
    s = ""
    while n > 0:
        n, r = divmod(n, 58)
        s = _B58[r] + s
    zeros = len(data) - len(data.lstrip(b"\x00"))
    return "1" * zeros + (s or "")


def _b58_dec(s):
    n = 0
    for c in s.strip():
        n = n * 58 + _B58.index(c)
    zeros = len(s) - len(s.lstrip("1"))
    body = n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")
    return b"\x00" * zeros + body


@register("Base/Rot", "Base58 解码", "decode")
def base58_decode(text, key=""):
    t = re.sub(r"\s+", "", text)
    if any(c not in _B58 for c in t):
        return ""
    return _b2s(_b58_dec(t))


@register("Base/Rot", "Base58 编码", "encode")
def base58_encode(text, key=""):
    return _b58_enc(_s2b(text))


@register("Base/Rot", "Base85 解码", "decode")
def base85_decode(text, key=""):
    t = re.sub(r"\s+", "", text)
    return _b2s(base64.b85decode(t))


@register("Base/Rot", "Base85 编码", "encode")
def base85_encode(text, key=""):
    return base64.b85encode(_s2b(text)).decode()


_B36 = string.digits + string.ascii_lowercase


def _b36_enc(data):
    n = int.from_bytes(data, "big")
    if n == 0:
        return "0"
    s = ""
    while n:
        n, r = divmod(n, 36)
        s = _B36[r] + s
    return s


def _b36_dec(s):
    n = 0
    for c in s.strip().lower():
        n = n * 36 + _B36.index(c)
    return n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")


@register("Base/Rot", "Base36 解码", "decode")
def base36_decode(text, key=""):
    t = re.sub(r"\s+", "", text).lower()
    if not t or any(c not in _B36 for c in t):
        return ""
    return _b2s(_b36_dec(t))


@register("Base/Rot", "Base36 编码", "encode")
def base36_encode(text, key=""):
    return _b36_enc(_s2b(text))


def _rot_alpha(text, n):
    out = []
    for c in text:
        if "a" <= c <= "z":
            out.append(chr((ord(c) - 97 + n) % 26 + 97))
        elif "A" <= c <= "Z":
            out.append(chr((ord(c) - 65 + n) % 26 + 65))
        else:
            out.append(c)
    return "".join(out)


@register("Base/Rot", "ROT5 解码", "decode")
def rot5_decode(text, key=""):
    out = []
    for c in text:
        if "0" <= c <= "9":
            out.append(chr((ord(c) - 48 + 5) % 10 + 48))
        else:
            out.append(c)
    return "".join(out)


@register("Base/Rot", "ROT5 编码", "encode")
def rot5_encode(text, key=""):
    return rot5_decode(text)  # ROT5 自反


@register("Base/Rot", "ROT13 解码", "decode")
def rot13_decode(text, key=""):
    return _rot_alpha(text, 13)


@register("Base/Rot", "ROT13 编码", "encode")
def rot13_encode(text, key=""):
    return _rot_alpha(text, 13)


@register("Base/Rot", "ROT18 解码", "decode")
def rot18_decode(text, key=""):
    return _rot_alpha(rot5_decode(text), 13)


@register("Base/Rot", "ROT18 编码", "encode")
def rot18_encode(text, key=""):
    return rot18_decode(text)


def _rot47(text):
    out = []
    for c in text:
        o = ord(c)
        if 33 <= o <= 126:
            out.append(chr(33 + ((o - 33 + 47) % 94)))
        else:
            out.append(c)
    return "".join(out)


@register("Base/Rot", "ROT47 解码", "decode")
def rot47_decode(text, key=""):
    return _rot47(text)


@register("Base/Rot", "ROT47 编码", "encode")
def rot47_encode(text, key=""):
    return _rot47(text)


# ================================================================ URL/HTML/Unicode ===
@register("编码转换", "URL 解码", "decode")
def url_decode(text, key=""):
    return urllib.parse.unquote(text)


@register("编码转换", "URL 编码", "encode")
def url_encode(text, key=""):
    return urllib.parse.quote(text)


@register("编码转换", "URL 全解码(含+)", "decode")
def url_decode_plus(text, key=""):
    return urllib.parse.unquote_plus(text)


@register("编码转换", "HTML 实体解码", "decode")
def html_decode(text, key=""):
    return html_lib.unescape(text)


@register("编码转换", "HTML 实体编码", "encode")
def html_encode(text, key=""):
    return html_lib.escape(text, quote=True)


@register("编码转换", "Unicode 转义解码(\\u)", "decode")
def unicode_escape_decode(text, key=""):
    # 支持 \uXXXX, \xNN, \UXXXXXXXX
    try:
        return codecs.decode(text, "unicode_escape").encode("latin1", "replace").decode("utf-8", "replace")
    except Exception:
        return codecs.decode(text, "unicode_escape")


@register("编码转换", "Unicode 转义编码(\\u)", "encode")
def unicode_escape_encode(text, key=""):
    return text.encode("unicode_escape").decode()


@register("编码转换", "HTML 十进制实体编码", "encode")
def html_dec_encode(text, key=""):
    return "".join("&#%d;" % ord(c) for c in text)


@register("编码转换", "HTML 十六进制实体解码", "decode")
def html_hex_decode(text, key=""):
    def rep(m):
        try:
            return chr(int(m.group(1), 16))
        except Exception:
            return m.group(0)
    return re.sub(r"&#x([0-9a-fA-F]+);?", rep, text)


@register("编码转换", "HTML 十进制实体解码", "decode")
def html_dec_decode(text, key=""):
    def rep(m):
        try:
            return chr(int(m.group(1)))
        except Exception:
            return m.group(0)
    return re.sub(r"&#(\d+);?", rep, text)


@register("编码转换", "Escape(\\x) 解码", "decode")
def escape_decode(text, key=""):
    def rep(m):
        try:
            return chr(int(m.group(1), 16))
        except Exception:
            return m.group(0)
    return re.sub(r"\\x([0-9a-fA-F]{2})", rep, text)


@register("编码转换", "Escape(\\x) 编码", "encode")
def escape_encode(text, key=""):
    return "".join("\\x%02x" % b for b in _s2b(text))


@register("编码转换", "Bytes 字节串还原", "decode")
def bytes_restore(text, key=""):
    # 形如 b'abc' 或 b"abc"
    m = re.fullmatch(r"b(['\"])(.*)\1", text.strip(), re.S)
    if m:
        return m.group(2)
    return text


# ================================================================ 进制转换 ===
@register("进制转换", "二进制 转 文本", "decode")
def binary_to_text(text, key=""):
    nums = re.findall(r"[01]{8}", text)
    if not nums:
        nums = re.findall(r"[01]+", text)
    try:
        return "".join(chr(int(n, 2)) for n in nums)
    except Exception:
        return ""


@register("进制转换", "文本 转 二进制", "encode")
def text_to_binary(text, key=""):
    return " ".join(format(b, "08b") for b in _s2b(text))


@register("进制转换", "十六进制 转 文本", "decode")
def hex_to_text(text, key=""):
    return base16_decode(text)


@register("进制转换", "文本 转 十六进制", "encode")
def text_to_hex(text, key=""):
    return " ".join(format(b, "02x") for b in _s2b(text))


@register("进制转换", "十进制 ASCII 解码", "decode")
def dec_ascii_decode(text, key=""):
    nums = re.findall(r"\d+", text)
    return "".join(chr(int(n)) for n in nums if 0 <= int(n) <= 0x10FFFF)


@register("进制转换", "文本 转 十进制 ASCII", "encode")
def dec_ascii_encode(text, key=""):
    return " ".join(str(b) for b in _s2b(text))


@register("进制转换", "八进制 转 文本", "decode")
def octal_to_text(text, key=""):
    nums = re.findall(r"[0-7]{1,3}", text)
    return "".join(chr(int(n, 8)) for n in nums)


def _int_convert(text, key):
    """通用进制转换: key 形如 '16->10'"""
    m = re.match(r"(\d+)\s*->\s*(\d+)", key or "")
    if not m:
        return "请在密钥框输入目标格式，如 16->10"
    src, dst = int(m.group(1)), int(m.group(2))
    try:
        val = int(text.strip(), src)
        if dst == 2:
            return bin(val)[2:]
        if dst == 8:
            return oct(val)[2:]
        if dst == 16:
            return hex(val)[2:]
        digits = string.digits + string.ascii_uppercase
        s = ""
        while val:
            val, r = divmod(val, dst)
            s = digits[r] + s
        return s or "0"
    except Exception as e:
        return "转换失败: %s" % e


@register("进制转换", "通用进制转换(密钥指定)", "util", need_key=True)
def int_convert(text, key=""):
    return _int_convert(text, key)


# ================================================================ 古典密码 ===
@register("字密1", "埃特巴什(Atbash)", "decode")
def atbash(text, key=""):
    out = []
    for c in text:
        if "a" <= c <= "z":
            out.append(chr(ord("z") - (ord(c) - ord("a"))))
        elif "A" <= c <= "Z":
            out.append(chr(ord("Z") - (ord(c) - ord("A"))))
        else:
            out.append(c)
    return "".join(out)


def _caesar(text, n):
    return _rot_alpha(text, n)


@register("字密1", "凯撒密码(全25位移)", "decode")
def caesar_all(text, key=""):
    lines = []
    for n in range(1, 26):
        lines.append("[位移%02d] %s" % (n, _caesar(text, -n)))
    return "\n".join(lines)


@register("带key解密", "凯撒密码(指定位移)", "decode", need_key=True)
def caesar_key(text, key=""):
    try:
        n = int(key.strip())
    except Exception:
        n = 3
    return _caesar(text, -n)


MORSE = {
    "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.",
    "G": "--.", "H": "....", "I": "..", "J": ".---", "K": "-.-", "L": ".-..",
    "M": "--", "N": "-.", "O": "---", "P": ".--.", "Q": "--.-", "R": ".-.",
    "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-",
    "Y": "-.--", "Z": "--..", "0": "-----", "1": ".----", "2": "..---",
    "3": "...--", "4": "....-", "5": ".....", "6": "-....", "7": "--...",
    "8": "---..", "9": "----.", ".": ".-.-.-", ",": "--..--", "?": "..--..",
    "!": "-.-.--", "/": "-..-.", "-": "-....-", " ": "/",
}
MORSE_REV = {v: k for k, v in MORSE.items()}


@register("字密1", "摩斯密码 解码", "decode")
def morse_decode(text, key=""):
    words = text.strip().split("/")
    out = []
    for w in words:
        chars = w.strip().split()
        out.append("".join(MORSE_REV.get(c, "?") for c in chars))
    return " ".join(out)


@register("字密1", "摩斯密码 编码", "encode")
def morse_encode(text, key=""):
    return " ".join(MORSE.get(c.upper(), "") for c in text)


BACON = {
    "aaaaa": "a", "aaaab": "b", "aaaba": "c", "aaabb": "d", "aabaa": "e",
    "aabab": "f", "aabba": "g", "aabbb": "h", "abaaa": "i", "abaab": "k",
    "ababa": "l", "ababb": "m", "abbaa": "n", "abbab": "o", "abbba": "p",
    "abbbb": "q", "baaaa": "r", "baaab": "s", "baaba": "t", "baabb": "u",
    "babaa": "w", "babab": "x", "babba": "y", "babbb": "z",
}


@register("字密1", "培根密码 解码", "decode")
def bacon_decode(text, key=""):
    seq = "".join("a" if c in "aA0" else "b" if c in "bB1" else "" for c in text)
    out = []
    for i in range(0, len(seq) - 4, 5):
        out.append(BACON.get(seq[i:i + 5], "?"))
    return "".join(out)


@register("字密1", "培根密码 编码", "encode")
def bacon_encode(text, key=""):
    rev = {v: k for k, v in BACON.items()}
    out = []
    for c in text.lower():
        if c == "j":
            c = "i"
        if c == "v":
            c = "u"
        out.append(rev.get(c, "?????"))
    return "".join(out)


def _rail_fence(text, rails, decode=False):
    if rails <= 1:
        return text
    n = len(text)
    pattern = []
    row, direction = 0, 1
    for _ in range(n):
        pattern.append(row)
        if row == 0:
            direction = 1
        elif row == rails - 1:
            direction = -1
        row += direction
    if not decode:
        rows = [[] for _ in range(rails)]
        for ch, r in zip(text, pattern):
            rows[r].append(ch)
        return "".join("".join(r) for r in rows)
    counts = [pattern.count(r) for r in range(rails)]
    rows, idx = [], 0
    for c in counts:
        rows.append(list(text[idx:idx + c]))
        idx += c
    res, pos = [None] * n, [0] * rails
    for i, r in enumerate(pattern):
        res[i] = rows[r][pos[r]]
        pos[r] += 1
    return "".join(res)


@register("字密2", "栅栏密码(全栏数解码)", "decode")
def railfence_all(text, key=""):
    lines = []
    for rails in range(2, min(len(text), 13) + 1):
        lines.append("[%d栏] %s" % (rails, _rail_fence(text, rails, decode=True)))
    return "\n".join(lines)


@register("带key解密", "栅栏密码(指定栏数)", "decode", need_key=True)
def railfence_key(text, key=""):
    try:
        rails = int(key.strip())
    except Exception:
        rails = 2
    return _rail_fence(text, rails, decode=True)


def _vigenere(text, key, decode=False):
    if not key:
        key = "key"
    out, j = [], 0
    for c in text:
        if "a" <= c <= "z":
            k = ord(key[j % len(key)].lower()) - 97
            out.append(chr((ord(c) - 97 + (-k if decode else k)) % 26 + 97))
            j += 1
        elif "A" <= c <= "Z":
            k = ord(key[j % len(key)].lower()) - 97
            out.append(chr((ord(c) - 65 + (-k if decode else k)) % 26 + 65))
            j += 1
        else:
            out.append(c)
    return "".join(out)


@register("带key解密", "维吉尼亚 解码", "decode", need_key=True)
def vigenere_decode(text, key=""):
    return _vigenere(text, key or "key", decode=True)


@register("带key解密", "维吉尼亚 编码", "encode", need_key=True)
def vigenere_encode(text, key=""):
    return _vigenere(text, key or "key", decode=False)


def _modinv(a, m):
    for i in range(1, m):
        if (a * i) % m == 1:
            return i
    return None


@register("字密2", "仿射密码 解码", "decode")
def affine_decode(text, key=""):
    """仿射解码: y = a*x + b (mod 26), x = a^-1*(y-b)"""
    lines = []
    for a in (1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25):
        inv = _modinv(a, 26)
        if inv is None:
            continue
        for b in range(26):
            out = []
            for c in text:
                if "a" <= c <= "z":
                    y = ord(c) - 97
                    x = ((y - b) * inv) % 26
                    out.append(chr(x + 97))
                elif "A" <= c <= "Z":
                    y = ord(c) - 65
                    x = ((y - b) * inv) % 26
                    out.append(chr(x + 65))
                else:
                    out.append(c)
            lines.append("[a=%d,b=%d] %s" % (a, b, "".join(out)))
    return "\n".join(lines)


def _xor(data, key):
    kb = _s2b(key) if key else b"\x00"
    return bytes(b ^ kb[i % len(kb)] for i, b in enumerate(data))


@register("带key解密", "XOR 解密(密钥，十进制/字符)", "decode", need_key=True)
def xor_decode(text, key=""):
    raw = _s2b(text)
    k = key.strip()
    if re.fullmatch(r"\d+", k):
        kb = bytes([int(k) % 256])
    else:
        kb = _s2b(k or "\x00")
    res = bytes(b ^ kb[i % len(kb)] for i, b in enumerate(raw))
    return _b2s(res)


@register("带key解密", "XOR 单字节爆破", "decode")
def xor_brute(text, key=""):
    lines = []
    raw = _s2b(text)
    for k in range(256):
        res = _b2s(bytes(b ^ k for b in raw))
        if readability(res) > 0.9:
            lines.append("[key=0x%02x] %s" % (k, res))
    return "\n".join(lines) if lines else "未发现可读结果"


# ================================================================ 哈希 ===
def _hash(func):
    def inner(text, key=""):
        return func(_s2b(text)).hexdigest()
    return inner


@register("哈希", "MD5", "hash")
def md5(text, key=""):
    return hashlib.md5(_s2b(text)).hexdigest()


@register("哈希", "SHA1", "hash")
def sha1(text, key=""):
    return hashlib.sha1(_s2b(text)).hexdigest()


@register("哈希", "SHA224", "hash")
def sha224(text, key=""):
    return hashlib.sha224(_s2b(text)).hexdigest()


@register("哈希", "SHA256", "decode")
def sha256(text, key=""):
    return hashlib.sha256(_s2b(text)).hexdigest()


@register("哈希", "SHA384", "hash")
def sha384(text, key=""):
    return hashlib.sha384(_s2b(text)).hexdigest()


@register("哈希", "SHA512", "hash")
def sha512(text, key=""):
    return hashlib.sha512(_s2b(text)).hexdigest()


@register("哈希", "CRC32", "hash")
def crc32(text, key=""):
    return format(zlib.crc32(_s2b(text)) & 0xFFFFFFFF, "08x")


# 常见 MD5 反查表
MD5_TABLE = {
    "d41d8cd98f00b204e9800998ecf8427e": "(空字符串)",
    "e10adc3949ba59abbe56e057f20f883e": "123456",
    "21232f297a57a5a743894a0e4a801fc3": "admin",
    "5f4dcc3b5aa765d61d8327deb882cf99": "password",
    "202cb962ac59075b964b07152d234b70": "123",
    "827ccb0eea8a706c4c34a16891f84e7b": "12345",
    "21232f297a57a5a743894a0e4a801fc3": "admin",
    "c4ca4238a0b923820dcc509a6f75849b": "1",
    "81dc9bdb52d04dc20036dbd8313ed055": "1234",
    "e10adc3949ba59abbe56e057f20f883e": "123456",
}


@register("在线解密", "MD5 常见值反查", "decode")
def md5_lookup(text, key=""):
    t = text.strip().lower()
    hit = MD5_TABLE.get(t)
    return hit if hit else "未在常见表中找到"


# ================================================================ 其他工具 ===
@register("其他工具", "字符串反转", "decode")
def reverse_text(text, key=""):
    return text[::-1]


@register("其他工具", "大小写互换", "util")
def swap_case(text, key=""):
    return text.swapcase()


@register("其他工具", "转小写", "util")
def to_lower(text, key=""):
    return text.lower()


@register("其他工具", "转大写", "util")
def to_upper(text, key=""):
    return text.upper()


@register("其他工具", "去除空白字符", "util")
def strip_space(text, key=""):
    return re.sub(r"\s+", "", text)


@register("其他工具", "全角转半角", "util")
def full_to_half(text, key=""):
    out = []
    for c in text:
        o = ord(c)
        if o == 0x3000:
            o = 32
        elif 0xFF01 <= o <= 0xFF5E:
            o -= 0xFEE0
        out.append(chr(o))
    return "".join(out)


@register("其他工具", "半角转全角", "util")
def half_to_full(text, key=""):
    out = []
    for c in text:
        o = ord(c)
        if o == 32:
            o = 0x3000
        elif 0x21 <= o <= 0x7E:
            o += 0xFEE0
        out.append(chr(o))
    return "".join(out)


@register("其他工具", "字符统计", "util")
def char_count(text, key=""):
    from collections import Counter
    c = Counter(text)
    return "\n".join("%r : %d" % (k, v) for k, v in c.most_common())


@register("其他工具", "ROT13(Base64式)再解码", "decode")
def double_base64(text, key=""):
    cur = text
    for _ in range(5):
        try:
            nxt = base64_decode(cur)
        except Exception:
            break
        if nxt == cur or not nxt:
            break
        cur = nxt
    return cur


# ================================================================ 批量解码 ---
def get_categories():
    """返回所有分类名(按注册顺序去重)"""
    seen, cats = set(), []
    for item in REGISTRY:
        if item["category"] not in seen:
            seen.add(item["category"])
            cats.append(item["category"])
    return cats


def decode_all(text, key="", kinds=("decode",)):
    """
    遍历注册表中指定 kind 的功能尝试解码，返回按可读性排序的结果。
    返回: list of (score, category, name, result)
    """
    results = []
    for item in REGISTRY:
        if item["kind"] not in kinds:
            continue
        try:
            r = item["func"](text, key)
        except Exception:
            continue
        if not r or r == text:
            continue
        if r.strip().startswith(NOISE_PREFIX):
            continue
        score = readability(r)
        # 多行枚举类结果(凯撒全位移/栅栏全栏数/仿射)降权，让精确解码优先
        if r.count("\n") >= 3:
            score *= 0.6
        results.append((score, item["category"], item["name"], r))
    results.sort(key=lambda x: -x[0])
    return results
