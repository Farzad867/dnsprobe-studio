# DNSProbe & Proxy Studio

پنل وب **۱۰۰٪ آفلاین** و ابزار خط‌فرمان (CLI) پرسرعت برای تست هم‌زمان و دقیق:
- **سرورهای DNS / DoT / DoH** و سازگاری با تانل‌های **`dnstt`**، **`Slipstream`** و **`iodine`** (همراه با تشخیص **DNS Hijack**)
- **پروکسی‌ها و سابسکریپشن‌ها** با پشتیبانی بومی (بدون نیاز به هسته خارجی):
  - **Shadowsocks (`ss://`)**: AEAD کلاسیک (`aes-128/256-gcm`، `chacha20-ietf-poly1305`)، **Shadowsocks 2022** (تک‌کاربره و چندکاربره `BLAKE3`) و سایفرهای قدیمی (`cfb`/`ctr`/`chacha20-ietf`/`rc4-md5`)
  - **SOCKS5 / SOCKS5h** (با احراز هویت + تست اختیاری **UDP Associate**) و **SOCKS4 / SOCKS4a**
  - **HTTP / HTTPS Proxy** (تونل `CONNECT` + fallback درخواست مستقیم + Basic Auth)
  - **Trojan (`trojan://`)**، **VLESS (`vless://`)** و **VMess AEAD (`vmess://`)** روی TCP / TLS / WebSocket
  - **MTProto تلگرام (`tg://proxy` / `https://t.me/proxy`)** (Fake-TLS `ee` و Obfuscated2 `dd`)
  - **اسکن رنج IP / CIDR** (`192.168.1.0/24`، `192.168.1.0/24:1080,8080,3128`، `192.168.1.1-192.168.1.50:1080`) با استریم کم‌مصرف رم (`O(1)`) و **تشخیص خودکار نوع پروکسی** (`SOCKS5 → HTTP → SOCKS4`)
  - **دیکد خودکار سابسکریپشن Base64** و خروجی آماده برای Import در `v2rayN` / `Hiddify` / `Nekoray`
  - **دو نمای کاربری (`✨ ساده` و `⚙ حرفه‌ای`)** همراه با پروفایل‌های آماده برای شرایط محدودیت شبکه و چک سخت‌گیرانه `HTTP 204` (حذف صفحات فیلتر `302`/`200` جعلی)

> **نکته وابستگی‌ها:** بخش‌های DNS، SOCKS، HTTP/S، Trojan، VLESS و MTProto بدون نصب هیچ پکیج اضافه‌ای (صرفاً با کتابخانه استاندارد Python 3) اجرا می‌شوند. نصب `cryptography` فقط برای **Shadowsocks** و **VMess** لازم است.

---

## پیش‌نمایش پنل وب

### ۱. تب تست DNS / dnstt / Slipstream / iodine
![DNSProbe Studio - DNS Panel](screenshots/dns-panel.png)

### ۲. تب تست پروکسی / Shadowsocks / V2Ray / رنج IP (CIDR)
![DNSProbe Studio - Proxy & Shadowsocks Panel](screenshots/proxy-panel.png)

---

## آموزش اجرا روی لینوکس (Linux)

### ۱. نصب پیش‌نیازها (بدون نیاز به `pip` و بدون خطای PEP 668)
- **Ubuntu / Debian / Linux Mint / Kali:**
  ```bash
  sudo apt update && sudo apt install -y python3 python3-cryptography git
  ```
- **Arch Linux / Manjaro / CachyOS:**
  ```bash
  sudo pacman -S --needed python python-cryptography git
  ```
- **Fedora / RHEL / Rocky:**
  ```bash
  sudo dnf install -y python3 python3-cryptography git
  ```

### ۲. دانلود و اجرا
```bash
git clone https://github.com/Farzad867/dnsprobe-studio.git
cd dnsprobe-studio
python3 server.py
```
سپس در مرورگر باز کنید:
```text
http://127.0.0.1:8787/
```
*(برای پورت دلخواه: `python3 server.py --port 9090` — اگر روی توزیع دیگری هستید که بسته سیستمی نداشت، می‌توانید از `python3 -m venv .venv && .venv/bin/pip install -r requirements.txt && .venv/bin/python server.py` استفاده کنید.)*

---

## آموزش اجرا روی ویندوز (Windows 10 / 11)

### ۱. نصب Python
1. از سایت [python.org/downloads](https://www.python.org/downloads/) آخرین نسخه **Python 3** را دانلود و نصب کنید.
2. **مهم:** در صفحه اول نصب حتماً تیک **`Add python.exe to PATH`** را بزنید.

### ۲. دانلود پروژه
- اگر `git` دارید، در **PowerShell** یا **CMD** بزنید:
  ```powershell
  git clone https://github.com/Farzad867/dnsprobe-studio.git
  cd dnsprobe-studio
  ```
- یا از بالای همین صفحه دکمه سبز **`Code → Download ZIP`** را بزنید، فایل را Extract کنید و داخل پوشه، در نوار آدرس عبارت `cmd` را تایپ و Enter بزنید.

### ۳. نصب پکیج رمزنگاری (برای Shadowsocks و VMess)
```powershell
pip install -r requirements.txt
```

### ۴. اجرای پنل وب
```powershell
python server.py
```
سپس مرورگر را باز کنید و بروید به:
```text
http://127.0.0.1:8787/
```

---

## آموزش اجرا روی اندروید (Android با Termux)

روی گوشی اندروید بدون نیاز به روت، از طریق **Termux** می‌توانید کل پنل را اجرا کنید و مستقیم در مرورگر خود گوشی (`Chrome` یا `Firefox`) باز کنید!

### ۱. نصب Termux
> **مهم:** نسخه گوگل‌پلی Termux قدیمی است؛ حتماً آخرین نسخه را از **F-Droid** یا گیت‌هاب رسمی [termux/termux-app](https://github.com/termux/termux-app/releases) نصب کنید.

### ۲. نصب پیش‌نیازها داخل Termux
در محیط Termux دستورات زیر را بزنید:
```bash
pkg update
pkg install -y python git python-cryptography
```
> **نکته مهم:** بسته `python-cryptography` به‌صورت رسمی و از پیش کامپایل‌شده در مخزن Termux وجود دارد؛ پس در چند ثانیه نصب می‌شود و نیاز به `pip` یا کامپایل سنگین روی گوشی ندارد.

### ۳. دریافت و اجرای پنل
```bash
git clone https://github.com/Farzad867/dnsprobe-studio.git
cd dnsprobe-studio
python server.py
```
حالا بدون بستن Termux، مرورگر گوشی را باز کنید و وارد آدرس زیر شوید:
```text
http://127.0.0.1:8787/
```
*(برای آپلود فایل‌های `.txt` از حافظه گوشی، در Termux یک‌بار `termux-setup-storage` را بزنید؛ یا مستقیم از دکمه «📂 فایل .txt» داخل مرورگر انتخاب کنید.)*

---

## اجرای خط‌فرمان (CLI) بدون مرورگر

### تست DNS / dnstt / Slipstream / iodine
```bash
python3 dnsprobe.py \
  -i my_resolvers.txt \
  -d my_domains.txt \
  --workers 96 --rate 150 --timeout 2.0
```

### تست پروکسی / Shadowsocks / ساب Base64 / رنج IP
```bash
python3 proxyprobe.py \
  -i my_proxies.txt \
  --range-ports 1080,8080,3128 \
  --workers 64 --timeout 4.0 --udp
```

---

## فرمت‌های ورودی پشتیبانی‌شده

### تب DNS / تانل
```text
1.1.1.1
8.8.8.8:53
192.168.1.0/24
tls://dns.quad9.net:853
https://cloudflare-dns.com/dns-query
```

### تب پروکسی / Shadowsocks
```text
ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@1.2.3.4:8388#SS-AEAD
ss://2022-blake3-aes-128-gcm:BASE64PSK@1.2.3.4:8388#SS-2022
socks5://user:pass@1.2.3.4:1080
socks4://1.2.3.4:1080
http://user:pass@1.2.3.4:8080
trojan://password@example.com:443?sni=example.com&type=ws&path=/ws
vless://uuid@example.com:443?security=tls&type=ws&path=/ws
vmess://eyJ2IjoiMiIs...
tg://proxy?server=1.2.3.4&port=443&secret=ee...
192.168.1.0/24
192.168.1.0/24:1080,8080,3128
192.168.1.1-192.168.1.50:1080,8080
```
*(همچنین می‌توانید متن **Base64** سابسکریپشن را مستقیم پیست کنید تا به‌صورت خودکار دیکد شود.)*

---

## ذخیره خودکار نتایج

تمام خروجی‌های سالم هر اجرا به‌صورت خودکار در پوشه `runs/<timestamp>/` ذخیره می‌شوند:
- بخش DNS: `working_dnstt.txt`، `working_slipstream.txt`، `working_iodine.txt`، `working_all.txt`، `results.csv`، `results.json`
- بخش پروکسی: `working_all.txt`، `working_base64.txt` (ساب آماده)، `working_ss.txt`، `working_socks.txt`، `working_http.txt`، `working_v2ray.txt`، `working_mtproto.txt`، `results.csv`، `results.json`

---

> **مسئولیت استفاده:** این ابزار برای عیب‌یابی شبکه، تست سرورهای شخصی و بررسی سازگاری پروتکل‌ها در شبکه‌های مجاز طراحی شده است. لطفاً تنها روی سرورها و رنج‌های مجاز استفاده کنید.
