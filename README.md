# Wyrmscan v0.1

[🇺🇿 O'zbek](#ozbekcha) | [🇬🇧 English](#english) | [🇷🇺 Русский](#russian)

---

## O'zbek'cha

### Nima?
Wyrmscan — AI-powered avtomatik pentesting agent. Claude AI yordamida web saytlarni skanerlab, zaif tomonlarni topadi va tuzatish yo'llarini tavsiya beradi.

### Imkoniyatlari
- 🔍 Avtomatik port skanerlash (nmap)
- 🌐 Web zaifliklarni aniqlash (nikto)
- 🔒 SSL/TLS konfiguratsiyasini tekshirish (sslscan)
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

---

## English

### What?
Wyrmscan — AI-powered automated pentesting agent. Uses Claude AI to scan websites, detect vulnerabilities, and suggest remediation steps.

### Features
- 🔍 Automated port scanning (nmap)
- 🌐 Web vulnerability detection (nikto)
- 🔒 SSL/TLS configuration check (sslscan)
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
- 🔒 Проверка SSL/TLS конфигурации (sslscan)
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
