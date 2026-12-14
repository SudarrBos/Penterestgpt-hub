# SOURCE — AZOVSTAL ROADMAP EP03

Python 3 + numpy + Pillow + scipy + ffmpeg (Linux render environment). Paths in the scripts point to the session work folder.

1. `extract17.py` — витягує кадри кожного шоту (`shots17.py`) з оригінальних записів (IMG_0313.mp4, IMG_0233.mp4, v_b0a9.mp4) у `ep03/shots/<ID>/`.
2. `cat render17_head.py render17_body.py > render17.py && python3 render17.py full 4` — рендер відео (render17_head потребує допоміжних модулів серії gfx/render3/render4 з попередніх випусків).
3. `python3 audio17.py` — звукове зведення (уся музика й ефекти синтезовані процедурно, сторонніх аудіо немає).
4. `python3 cover17.py` — обкладинка.
5. `tts/` — оригінальні кліпи озвучення (Speko → Cartesia sonic-3.5, той самий голос серії), обробка в audio17.py (rubberband pitch 0.95, tempo 1.04, EQ, компресор).
