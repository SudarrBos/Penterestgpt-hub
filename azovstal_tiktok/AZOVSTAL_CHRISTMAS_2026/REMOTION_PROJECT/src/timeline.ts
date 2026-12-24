// Усі написи й таймінги в одному місці: редагуйте тут, без перемонтажу.
// Час у секундах. y — центр блоку в частках висоти кадру (0 = верх, 1 = низ).
export const FPS = 30;
export const DURATION_S = 75;

export type Line = {text: string; font: 'display' | 'serif' | 'serifItalic'; size: number; weight?: number; tracking?: number; color?: string; delay?: number; gap?: number};
export type Block = {id: string; from: number; to: number; y: number; scrim?: number; lines: Line[]; accent?: boolean};

const MILK = '#F4EBDD';
export const BLOCKS: Block[] = [
  {id: 'intro', from: 2.5, to: 8.4, y: 0.255, scrim: 0.25, accent: true, lines: [
    {text: '24 ГРУДНЯ 2026', font: 'display', size: 34, weight: 500, tracking: 0.32, color: MILK},
    {text: 'СЬОГОДНІ — СВЯТВЕЧІР', font: 'display', size: 52, weight: 700, tracking: 0.06, delay: 1.6, gap: 26},
  ]},
  {id: 'road', from: 9.8, to: 16.7, y: 0.738, scrim: 0.4, lines: [
    {text: 'Навіть у найтемніші часи', font: 'serif', size: 77, weight: 600},
    {text: 'ми потребуємо світла.', font: 'serif', size: 77, weight: 600, delay: 1.7, gap: 4},
  ]},
  {id: 'house', from: 19.3, to: 24.3, y: 0.715, scrim: 0.45, lines: [
    {text: 'Навіть у світі, де кожен день —', font: 'serif', size: 69, weight: 600},
    {text: 'боротьба за виживання...', font: 'serif', size: 69, weight: 600, delay: 1.5, gap: 4},
  ]},
  {id: 'friends', from: 25.0, to: 30.9, y: 0.175, scrim: 0.3, lines: [
    {text: 'Найцінніше — люди, які поруч.', font: 'serif', size: 72, weight: 600},
  ]},
  {id: 'table', from: 33.9, to: 42.6, y: 0.185, scrim: 0.35, lines: [
    {text: 'Навіть у найхолоднішому світі', font: 'serif', size: 69, weight: 600},
    {text: 'найважливіше — тепло тих, хто поруч.', font: 'serif', size: 64, weight: 600, delay: 2.4, gap: 6},
  ]},
  {id: 'community', from: 44.6, to: 49.7, y: 0.585, scrim: 0.3, lines: [
    {text: 'Ми знаємо, як сильно', font: 'serif', size: 72, weight: 600},
    {text: 'ви чекаєте на AZOVSTAL.', font: 'serif', size: 72, weight: 600, delay: 1.5, gap: 4},
  ]},
  {id: 'announce', from: 50.6, to: 58.3, y: 0.625, scrim: 0.55, accent: true, lines: [
    {text: '25 ГРУДНЯ 2026', font: 'display', size: 44, weight: 500, tracking: 0.3, color: MILK},
    {text: 'БЕТА-ТЕСТУВАННЯ', font: 'display', size: 66, weight: 800, tracking: 0.01, delay: 0.7, gap: 22},
    {text: 'ПЕРЕНОСИТЬСЯ', font: 'display', size: 78, weight: 800, tracking: 0.01, delay: 1.5, gap: 2},
    {text: 'Нову дату оголосимо згодом.', font: 'serifItalic', size: 60, weight: 600, color: MILK, delay: 3.0, gap: 36},
  ]},
  {id: 'thanks', from: 59.0, to: 63.6, y: 0.265, scrim: 0.25, lines: [
    {text: 'Дякуємо, що залишаєтеся з нами.', font: 'serif', size: 72, weight: 600},
  ]},
];

// Фінал: з'являється поступово й тримається до затемнення.
export const FINAL = {
  from: 64.6, fadeOut: [73.2, 74.9] as [number, number],
  headline: {at: 64.6, y: 0.27},
  wish: {at: 66.6, y: 0.37},
  logo: {at: 68.3, y: 0.6},
  bye: {at: 69.9, y: 0.69},
};

// Де падає сніг (лише надворі). Пари [початок, кінець] з плавними краями.
export const SNOW_RANGES: [number, number][] = [[0, 22.6], [42.3, 75]];
// Положення різдвяної зірки (x, y у частках кадру) за часом.
export const STAR_KEYS: [number, number, number, number][] = [
  // t, x, y, сила світіння
  [0.6, 0.515, 0.089, 0], [1.6, 0.515, 0.088, 1], [8.0, 0.515, 0.081, 1], [9.0, 0.515, 0.08, 0],
  [54.6, 0.515, 0.088, 0], [56.0, 0.515, 0.09, 1], [61, 0.515, 0.1, 1], [64, 0.515, 0.111, 1],
  [67, 0.515, 0.123, 1], [70, 0.515, 0.137, 1], [72, 0.515, 0.145, 1], [73.6, 0.515, 0.151, 0.8], [74.8, 0.515, 0.155, 0],
];
