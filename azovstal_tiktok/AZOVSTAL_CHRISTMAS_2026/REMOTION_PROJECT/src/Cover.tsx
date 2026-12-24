import React from 'react';
import {AbsoluteFill, Img, staticFile} from 'remotion';
import {FONT} from './fonts';

const SHADOW = '0 2px 4px rgba(0,0,0,0.6), 0 6px 26px rgba(0,0,0,0.6)';
export const Cover: React.FC = () => (
  <AbsoluteFill>
    <Img src={staticFile('cover_bg.png')} style={{width: '100%', height: '100%'}} />
    <div style={{position: 'absolute', left: -200, right: -200, top: 1040, height: 560, background: 'radial-gradient(ellipse 50% 50% at 50% 50%, rgba(5,8,14,0.7), rgba(5,8,14,0.35) 50%, rgba(5,8,14,0) 100%)'}} />
    <div style={{position: 'absolute', left: 0, right: 0, top: 1150, display: 'flex', flexDirection: 'column', alignItems: 'center', textShadow: SHADOW, color: '#fff'}}>
      <Img src={staticFile('logo.png')} style={{width: 170, height: 143, objectFit: 'contain', filter: 'drop-shadow(0 6px 20px rgba(0,0,0,0.6))'}} />
      <div style={{fontFamily: FONT.display, fontWeight: 800, fontSize: 70, letterSpacing: '0.03em', marginTop: 34}}>ЗІ СВЯТВЕЧОРОМ</div>
      <div style={{fontFamily: FONT.display, fontWeight: 500, fontSize: 32, letterSpacing: '0.3em', marginTop: 18, color: '#F4EBDD'}}>24 ГРУДНЯ 2026</div>
    </div>
  </AbsoluteFill>
);
