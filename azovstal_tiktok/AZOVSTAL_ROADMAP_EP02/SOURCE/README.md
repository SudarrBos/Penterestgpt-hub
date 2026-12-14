# SOURCE — AZOVSTAL ROADMAP EP02

- `timeline16.py` — текст, таймінги озвучення (TEMPO 1.04), межі сцен, субтитри.
- `shots16.py` — шот-лист: джерело, таймкод, швидкість, вікно віртуальної камери (початок → кінець), підпис.
- `render16_head.py` + `render16_body.py` — рендер (`cat render16_head.py render16_body.py > render16.py; python3 render16.py full 4`).
  Кадри джерел витягуються в `ep02/shots/Sxx/` командою ffmpeg (`-ss <in> -t <dur> -vf fps=30`).
- `audio16.py` — обробка голосу, процедурна музика / SFX, зведення.
- `cover16.py` — обкладинка на основі кадру головного меню.
- `land15.py`, `intervals.py` — спільні модулі серії; `tts/q1–q9.wav` — вихідні кліпи голосу.
