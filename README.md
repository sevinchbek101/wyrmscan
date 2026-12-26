# Wyrmscan v0.3

[🇺🇿 O'zbek](#ozbekcha) | [🇬🇧 English](#english) | [🇷🇺 Русский](#russian)

---

## O'zbek'cha

### Nima?
Wyrmscan — AI-powered avtomatik pentesting agent. Claude AI yordamida web saytlarni skanerlab, zaif tomonlarni topadi va tuzatish yo'llarini tavsiya beradi.

### Imkoniyatlari
- 🔍 Avtomatik port skanerlash (nmap)
- 🌐 Web zaifliklarni aniqlash (nikto)
- 🔒 SSL/TLS konfiguratsiyasini tekshirish (sslscan, testssl.sh)
- 💉 SQL injection test (sqlmap)
- 📁 Yashirin kataloglarni topish (dirb, gobuster)
- 🔎 CMS/texnologiya aniqlash (whatweb)
- 🔧 WordPress skanerлash (wpscan)
- 🌍 Subdomain enumeration (sublist3r)
- 🛡️ WAF aniqlash (wafw00f)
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
`.env` faylga API kalitingizni qo'shing:
```
AIHUBMIX_API_KEY=sizning_kalitingiz
```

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

### Port Notation (v0.3)
```
wyrmscan> localhost:8080 dagi zayifliklarni top   # host:port
wyrmscan> http://localhost:8080 ni skanla          # http URL
wyrmscan> https://example.com:8443 ustida tekshiruv # https URL
```
Bare host bo'lsa default port 80/443 ishlatiladi. Host targets.json da ro'yxatdan o'tgan bo'lishi kerak.

---

## English

### What?
Wyrmscan — AI-powered automated pentesting agent. Uses Claude AI to scan websites, detect vulnerabilities, and suggest remediation steps.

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
Add your API key to `.env` file:
```
AIHUBMIX_API_KEY=your_api_key_here
```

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
Wyrmscan — AI-powered автоматический pentesting агент. Использует Claude AI для сканирования сайтов, обнаружения уязвимостей и рекомендаций по исправлению.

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
Добавьте API ключ в файл `.env`:
```
AIHUBMIX_API_KEY=ваш_api_ключ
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
MIT

## Warning
⚠️ **Use only on authorized targets. Unauthorized scanning is illegal.**
