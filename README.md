# Wyrmscan v0.4

[🇺🇿 O'zbekcha](#ozbekcha) | [🇬🇧 English](#english) | [🇷🇺 Русский](#russian)

---

## O'zbekcha

### Nima?
Wyrmscan — AI-powered avtomatik pentesting agent. Google Gemini AI yordamida web saytlarni skanerlab, zaif tomonlarni topadi va tuzatish yo'llarini tavsiya beradi.

### Imkoniyatlari
- 🔍 Avtomatik port skanerlash (nmap)
- 🌐 Web zaifliklarni aniqlash (nikto)
- 🔒 SSL/TLS konfiguratsiyasini tekshirish (sslscan, testssl.sh)
- 💉 SQL injection test (sqlmap)
- 📁 Yashirin kataloglarni topish (dirb, gobuster)
- 🔎 CMS/texnologiya aniqlash (whatweb)
- 🔧 WordPress skanerlash (wpscan)
- 🌍 Subdomain enumeration (sublist3r)
- 🛡️ WAF aniqlash (wafw00f)
- 🧪 XSS va LFI tekshiruvi (web_param_check)
- 🔢 Port qo'llab-quvvatlash: `host:port`, `http(s)://host:port`
- 🛡️ Whitelist (faqat ruxsat etilgan saytlarni skanerlash)
- 📋 Audit log (barcha harakatlar yozib boriladi)
- 💬 O'zbek tilida interaktiv chat

### O'rnatish
```bash
git clone https://github.com/sevinchbek101/wyrmscan.git
cd wyrmscan
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
```

### Sozlash
Bepul Gemini API kalitini https://aistudio.google.com dan oling, keyin `.env` faylga yozing:
```
GEMINI_API_KEY=sizning_kalitingiz
```
Modelni o'zgartirish kerak bo'lsa (ixtiyoriy):
```
GEMINI_MODEL=gemini-3.8-flash
```
Standart model: `gemini-3.5-flash-lite`. Agar model band bo'lsa (503/504), dastur o'zi zaxira modelga o'tadi. Kalit nomi `.env`da `GEMINI_API_KEY` bo'lishi kerak; `Gemini_ai_api_key` kabi nomlar ham topiladi. Model nomi AI Studio'dagi mavjud modellar ro'yxatidan olinadi. **Eslatma:** bepul tarifda Google promtlarni mahsulotini yaxshilash uchun ishlatishi mumkin. Maxfiy mijoz ma'lumotlari uchun ishlatmang.

### Ishga tushirish
```bash
./venv/bin/python wyrmscan.py
```

### Foydalanish
```
wyrmscan> example.com saytidagi zaifliklarni top
wyrmscan> targets
wyrmscan> exit
```

### Port notation (v0.3+)
```
wyrmscan> localhost:8080 dagi zaifliklarni top      # host:port
wyrmscan> http://localhost:8080 ni skanla           # http URL
wyrmscan> https://example.com:8443 ustida tekshiruv # https URL
```
Host `targets.json` da ro'yxatdan o'tgan bo'lishi kerak. Sxema ko'rsatilsa, web vositalar o'sha protokoldan foydalanadi (`https://` → HTTPS). Vosita o'rnatilmagan bo'lsa, dastur sudo parolini faqat o'sha paytda so'raydi.

### IDOR tekshiruvi uchun akkauntlar
`idor_check` ikkita test akkauntisiz natijani "tasdiqlanmagan" deb beradi. Akkauntlarni muhit o'zgaruvchisida bering (`email` B foydalanuvchini sahifada tanish uchun):
```bash
export WYRMSCAN_IDOR_ACCOUNTS='[{"username":"alice","password":"...","email":"alice@test.com"},{"username":"bob","password":"...","email":"bob@test.com"}]'
```
Faqat test uchun ochilgan akkauntlardan foydalaning.

---

## English

### What?
Wyrmscan — AI-powered automated pentesting agent. Uses Google Gemini AI to scan websites, detect vulnerabilities, and suggest remediation steps.

### Features
- 🔍 Automated port scanning (nmap)
- 🌐 Web vulnerability detection (nikto)
- 🔒 SSL/TLS configuration check (sslscan, testssl.sh)
- 💉 SQL injection testing (sqlmap)
- 📁 Hidden directory discovery (dirb, gobuster)
- 🔎 CMS/tech stack fingerprinting (whatweb)
- 🔧 WordPress scanning (wpscan)
- 🌍 Subdomain enumeration (sublist3r)
- 🛡️ WAF detection (wafw00f)
- 🧪 XSS and LFI check (web_param_check)
- 🔢 Port support: `host:port`, `http(s)://host:port`
- 🛡️ Whitelist (scan only authorized targets)
- 📋 Audit log (all actions recorded)
- 💬 Interactive chat in Uzbek

### Installation
```bash
git clone https://github.com/sevinchbek101/wyrmscan.git
cd wyrmscan
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
```

### Configuration
Get a free Gemini API key at https://aistudio.google.com and add it to `.env`:
```
GEMINI_API_KEY=your_api_key_here
```
Optional model override:
```
GEMINI_MODEL=gemini-3.8-flash
```
Default model is `gemini-3.5-flash-lite`. If a model is busy (503/504), the program switches to a fallback model automatically.

**Note:** on the free tier Google may use prompts to improve its products. Do not use it with confidential client data.

### Run
```bash
./venv/bin/python wyrmscan.py
```

### Usage
```
wyrmscan> scan example.com for vulnerabilities
wyrmscan> targets
wyrmscan> exit
```

---

## Russian

### Что это?
Wyrmscan — AI-powered автоматический pentesting агент. Использует Google Gemini AI для сканирования сайтов, обнаружения уязвимостей и рекомендаций по исправлению.

### Возможности
- 🔍 Автоматическое сканирование портов (nmap)
- 🌐 Обнаружение веб-уязвимостей (nikto)
- 🔒 Проверка SSL/TLS конфигурации (sslscan, testssl.sh)
- 💉 Тестирование SQL injection (sqlmap)
- 📁 Поиск скрытых директорий (dirb, gobuster)
- 🔎 Определение CMS/технологий (whatweb)
- 🔧 Сканирование WordPress (wpscan)
- 🌍 Перечисление поддоменов (sublist3r)
- 🛡️ Обнаружение WAF (wafw00f)
- 🧪 Проверка XSS и LFI (web_param_check)
- 🔢 Поддержка портов: `host:port`, `http(s)://host:port`
- 🛡️ Whitelist (сканирование только разрешенных целей)
- 📋 Audit log (все действия записываются)
- 💬 Интерактивный чат на узбекском языке

### Установка
```bash
git clone https://github.com/sevinchbek101/wyrmscan.git
cd wyrmscan
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
```

### Настройка
Получите бесплатный ключ Gemini API на https://aistudio.google.com и добавьте в `.env`:
```
GEMINI_API_KEY=ваш_api_ключ
```
Необязательно:
```
GEMINI_MODEL=gemini-3.8-flash
```

### Запуск
```bash
./venv/bin/python wyrmscan.py
```

### Использование
```
wyrmscan> сканировать example.com на уязвимости
wyrmscan> targets
wyrmscan> exit
```

---

## License
MIT (see [LICENSE](LICENSE))

## Warning
⚠️ **Use only on authorized targets. Unauthorized scanning is illegal.**
