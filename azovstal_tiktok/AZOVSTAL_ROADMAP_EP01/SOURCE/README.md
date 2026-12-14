# SOURCE — AZOVSTAL ROADMAP EP01

- `timeline15.py` — текст озвучення, таймінги фраз (TEMPO 1.04), мітки сцен, субтитри.
- `render15_head.py` + `render15_body.py` — рендер кадрів (`cat render15_head.py render15_body.py > render15.py`; `python3 render15.py still 2.0 12.5` або `python3 render15.py full 4`).
- `land15.py` — генератор стилізованих атмосферних пейзажів (не ігрові кадри).
- `audio15.py` — обробка голосу (rubberband, EQ, компресор), процедурна музика, вітер, SFX, зведення.
- `cover15.py` — шаблон обкладинки: `python3 cover15.py 02 "НАЗВА ВИПУСКУ"`.
- `intervals.py` — визначення інтервалів мовлення у кліпах TTS.
- `tts/r1–r10.wav` — вихідні кліпи голосу (Cartesia sonic-3.5 через Speko, 24 kHz).

Залежності з попередніх роликів серії (gfx.py, render3.py, render4.py, шрифт Oswald, логотип) лежать у `azovstal_tiktok/source` і в робочому каталозі збірки.
Реальні кадри: `assets/c14/pzA|pzB|pzC` (PROJECT ZERO з IMG_0313) і `assets/c15/game` (ігровий кадр із того самого запису, 58,2–60,5 с).
