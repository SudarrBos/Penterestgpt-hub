import React from 'react';
import {AbsoluteFill, Img, OffthreadVideo, interpolate, random, staticFile, useCurrentFrame, useVideoConfig, Easing} from 'remotion';
import {FONT} from './fonts';
import {BLOCKS, Block, FINAL, Line, SNOW_RANGES, STAR_KEYS} from './timeline';

const W = 1080, H = 1920;
const ease = Easing.bezier(0.22, 0.61, 0.36, 1);
const clamp = {extrapolateLeft: 'clamp', extrapolateRight: 'clamp'} as const;
const SHADOW = '0 2px 4px rgba(0,0,0,0.55), 0 4px 22px rgba(0,0,0,0.55)';

const snowAmount = (t: number) => Math.max(0, ...SNOW_RANGES.map(([a, b]) =>
  Math.min(interpolate(t, [a - 0.6, a + 0.9], [0, 1], clamp), interpolate(t, [b - 1.2, b], [1, 0], clamp))));

// Багатошаровий сніг: далекий дрібний, середній, близький розмитий (боке).
const LAYERS = [
  {n: 140, r: [1.2, 2.4], v: 55, drift: 18, op: 0.55, blur: 0, seed: 'far'},
  {n: 70, r: [2.4, 4.0], v: 95, drift: 30, op: 0.7, blur: 0.6, seed: 'mid'},
  {n: 9, r: [14, 26], v: 160, drift: 45, op: 0.18, blur: 9, seed: 'near'},
];
const Snow: React.FC<{t: number; layers: number[]; amount: number}> = ({t, layers, amount}) => {
  if (amount <= 0.001) return null;
  return (
    <svg width={W} height={H} style={{position: 'absolute', inset: 0}}>
      <defs>
        {LAYERS.map((L, i) => <filter key={i} id={`b${i}`} x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation={L.blur} /></filter>)}
      </defs>
      {layers.map((li) => {
        const L = LAYERS[li];
        return <g key={li} filter={L.blur ? `url(#b${li})` : undefined}>{Array.from({length: L.n}).map((_, k) => {
          const s = `${L.seed}${k}`;
          const r = L.r[0] + random(s + 'r') * (L.r[1] - L.r[0]);
          const sp = L.v * (0.7 + 0.6 * random(s + 'v'));
          const span = H + 80;
          const y = ((random(s + 'y') * span + t * sp) % span) - 40;
          const x = random(s + 'x') * (W + 60) - 30 + Math.sin(t * (0.4 + random(s + 'f')) + random(s + 'p') * 6.28) * L.drift;
          const tw = 0.75 + 0.25 * Math.sin(t * 1.3 + k);
          return <circle key={k} cx={x} cy={y} r={r} fill="#F2F5FA" opacity={L.op * tw * amount} />;
        })}</g>;
      })}
    </svg>
  );
};

const starAt = (t: number) => {
  const ts = STAR_KEYS.map((k) => k[0]);
  const ix = (j: number) => interpolate(t, ts, STAR_KEYS.map((k) => k[j]), clamp);
  return {x: ix(1), y: ix(2), a: ix(3)};
};
const StarGlow: React.FC<{t: number}> = ({t}) => {
  const s = starAt(t);
  if (s.a <= 0.001) return null;
  const pulse = 0.85 + 0.15 * Math.sin(t * 1.6);
  const R = 150;
  return (
    <div style={{position: 'absolute', left: s.x * W - R, top: s.y * H - R, width: 2 * R, height: 2 * R, opacity: s.a * pulse,
      background: 'radial-gradient(circle, rgba(255,246,225,0.55) 0%, rgba(255,240,210,0.22) 14%, rgba(220,230,255,0.07) 38%, rgba(0,0,0,0) 70%)'}} />
  );
};

// М'яка поява рядка крізь маску: прозорість, підйом, розмиття, «шторка» зліва направо.
const reveal = (t: number, start: number, dur = 1.2) => {
  const p = ease(Math.min(1, Math.max(0, (t - start) / dur)));
  return p;
};
const LineView: React.FC<{line: Line; t: number; start: number; out: number}> = ({line, t, start, out}) => {
  const p = reveal(t, start);
  const wipe = -30 + p * 160; // позиція м'якого краю маски, %
  const fam = line.font === 'display' ? FONT.display : FONT.serif;
  return (
    <div style={{
      fontFamily: fam, fontStyle: line.font === 'serifItalic' ? 'italic' : 'normal', fontWeight: line.weight ?? 500,
      fontSize: line.size, letterSpacing: `${line.tracking ?? 0.01}em`, color: line.color ?? '#FFFFFF',
      lineHeight: 1.12, marginTop: line.gap ?? 0, textAlign: 'center', whiteSpace: 'nowrap',
      textShadow: SHADOW, opacity: p * out, transform: `translateY(${(1 - p) * 16}px)`, filter: `blur(${(1 - p) * 6}px)`,
      WebkitMaskImage: `linear-gradient(90deg, #000 ${wipe - 25}%, transparent ${wipe}%)`,
      maskImage: `linear-gradient(90deg, #000 ${wipe - 25}%, transparent ${wipe}%)`,
    }}>{line.text}</div>
  );
};

const Accent: React.FC<{t: number; start: number; out: number}> = ({t, start, out}) => {
  const p = reveal(t, start, 1.8);
  return <div style={{width: 360 * p, height: 1.5, margin: '26px auto 0', opacity: 0.85 * out,
    background: 'linear-gradient(90deg, rgba(255,240,215,0), rgba(255,240,215,0.95), rgba(255,240,215,0))',
    boxShadow: '0 0 14px rgba(255,236,200,0.8)'}} />;
};

const Scrim: React.FC<{y: number; a: number; h?: number}> = ({y, a, h = 0.2}) => (
  <div style={{position: 'absolute', left: -W * 0.2, width: W * 1.4, top: (y - h) * H, height: 2 * h * H, opacity: a,
    background: 'radial-gradient(ellipse 50% 50% at 50% 50%, rgba(5,8,14,0.62) 0%, rgba(5,8,14,0.35) 45%, rgba(5,8,14,0) 100%)'}} />
);

const BlockView: React.FC<{b: Block; t: number}> = ({b, t}) => {
  if (t < b.from - 0.1 || t > b.to + 0.1) return null;
  const out = interpolate(t, [b.to - 0.9, b.to], [1, 0], clamp);
  const sIn = interpolate(t, [b.from - 0.2, b.from + 0.9], [0, 1], clamp);
  const lastDelay = Math.max(...b.lines.map((l) => l.delay ?? 0));
  return (
    <AbsoluteFill>
      {b.scrim ? <Scrim y={b.y} a={b.scrim * sIn * out / 0.6} h={b.id === 'announce' ? 0.17 : 0.11} /> : null}
      <div style={{position: 'absolute', left: 0, right: 0, top: b.y * H, transform: 'translateY(-50%)', display: 'flex', flexDirection: 'column', alignItems: 'center'}}>
        {b.lines.map((l, i) => <LineView key={i} line={l} t={t} start={b.from + (l.delay ?? 0)} out={out} />)}
        {b.accent ? <Accent t={t} start={b.from + lastDelay + 0.3} out={out} /> : null}
      </div>
    </AbsoluteFill>
  );
};

const Final: React.FC<{t: number}> = ({t}) => {
  if (t < FINAL.from - 0.1) return null;
  const out = interpolate(t, FINAL.fadeOut, [1, 0], clamp);
  const lp = reveal(t, FINAL.logo.at, 1.8);
  const glow = 0.5 + 0.5 * Math.sin((t - FINAL.logo.at) * 1.2);
  return (
    <AbsoluteFill>
      <Scrim y={0.32} a={0.55 * reveal(t, FINAL.from - 0.3, 1.5) * out} h={0.12} />
      <div style={{position: 'absolute', left: 0, right: 0, top: FINAL.headline.y * H, transform: 'translateY(-50%)', display: 'flex', flexDirection: 'column', alignItems: 'center'}}>
        <LineView t={t} start={FINAL.headline.at} out={out} line={{text: 'ЗІ СВЯТВЕЧОРОМ', font: 'display', size: 66, weight: 800, tracking: 0.03}} />
        <LineView t={t} start={FINAL.headline.at + 0.7} out={out} line={{text: 'ТА ПРИЙДЕШНІМ РІЗДВОМ!', font: 'display', size: 44, weight: 700, tracking: 0.04, gap: 10}} />
      </div>
      <div style={{position: 'absolute', left: 0, right: 0, top: FINAL.wish.y * H, transform: 'translateY(-50%)', display: 'flex', flexDirection: 'column', alignItems: 'center'}}>
        <LineView t={t} start={FINAL.wish.at} out={out} line={{text: 'Нехай у ваших домівках панують', font: 'serif', size: 60, weight: 600, color: '#F4EBDD'}} />
        <LineView t={t} start={FINAL.wish.at + 0.6} out={out} line={{text: 'мир, тепло та затишок.', font: 'serif', size: 60, weight: 600, color: '#F4EBDD', gap: 2}} />
      </div>
      <Scrim y={FINAL.logo.y + 0.04} a={0.45 * lp * out} h={0.12} />
      <div style={{position: 'absolute', left: W / 2 - 120, top: FINAL.logo.y * H - 101, width: 240, height: 202,
        opacity: lp * out, transform: `translateY(${(1 - lp) * 14}px) scale(${0.97 + 0.03 * lp})`, filter: `blur(${(1 - lp) * 5}px) drop-shadow(0 6px 22px rgba(0,0,0,0.6)) drop-shadow(0 0 ${10 + 8 * glow}px rgba(255,236,205,${0.12 + 0.08 * glow}))`}}>
        <Img src={staticFile('logo.png')} style={{width: '100%', height: '100%', objectFit: 'contain'}} />
      </div>
      <div style={{position: 'absolute', left: 0, right: 0, top: FINAL.bye.y * H, transform: 'translateY(-50%)', display: 'flex', justifyContent: 'center'}}>
        <LineView t={t} start={FINAL.bye.at} out={out} line={{text: 'До зустрічі в Чорнорусі.', font: 'serif', size: 62, weight: 600}} />
      </div>
    </AbsoluteFill>
  );
};

export const Overlay: React.FC<{withVideo?: boolean}> = ({withVideo}) => {
  const frame = useCurrentFrame();
  const {fps} = useVideoConfig();
  const t = frame / fps;
  const snow = snowAmount(t);
  return (
    <AbsoluteFill style={{backgroundColor: withVideo ? '#000' : 'transparent'}}>
      {withVideo ? <OffthreadVideo src={staticFile('base.mp4')} muted /> : null}
      <StarGlow t={t} />
      <Snow t={t} layers={[0]} amount={snow} />
      {BLOCKS.map((b) => <BlockView key={b.id} b={b} t={t} />)}
      <Final t={t} />
      <Snow t={t} layers={[1, 2]} amount={snow} />
    </AbsoluteFill>
  );
};
