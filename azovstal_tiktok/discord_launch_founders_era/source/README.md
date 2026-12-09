# AZOVSTAL DAYZ — Discord Launch (Founder's Era)

Rendering pipeline (Python + numpy/PIL + ffmpeg):

1. `timeline11.py` holds the voiceover clips, pauses and word timings.
2. Render the video: `python3 render11.py full 4`.
3. Mix voice, music and SFX: `python3 audio11.py`.
4. Build the cover: `python3 cover11.py`.

Shared modules from earlier videos are required: gfx, render3, render4 and scenes, plus fonts and assets.
The `sprites/` folder holds the transparent PNG sprites of the character (green background removed).
