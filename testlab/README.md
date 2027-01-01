# Wyrmscan Test Bazasi

Faollar uchun maxalliy zaif test saytlar va agent natijasini o'lchash skripti.
Faqat 127.0.0.1 da ishlaydi, internetga chiqmaydi.

## Saytlar

| Sayt | Port | Zaifliklar |
|------|------|-----------|
| `sites/webapp.py` | 8081 | SQL Injection (POST login), XSS (`search`), LFI (`page`) |
| `sites/idor_admin.py` | 8082 | IDOR (`/profile?id=2`), ochiq `/admin`, standart parol `admin:admin` |
| `sites/clean.py` | 8083 | Zaifliksiz toza sayt (topilmalar soni 0 bo'lishi kerak) |
| `sites/tls_site.py` | 8443 | HTTPS, o'z-o'zidan imzolangan sertifikat |

## Ishlatish

1-terminalda saytlarni ishga tushiring:
```bash
python3 run_lab.py
```

2-terminalda agentni o'lchang:
```bash
../venv/bin/python eval_agent.py
# yoki bitta sayt:
../venv/bin/python eval_agent.py --target webapp
# natijani faylga saqlash:
../venv/bin/python eval_agent.py --output results.json
```

Skript agent hisobotini `ground_truth.json` dagi kalit so'zlar bo'yicha tekshiradi va
"topildi / kutilgan" foizini chiqaradi. `results.json` da har bir hisobotning to'liq
matni ham saqlanadi.
