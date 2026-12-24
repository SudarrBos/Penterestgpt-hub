import '@fontsource/unbounded/cyrillic-500.css';
import '@fontsource/unbounded/cyrillic-700.css';
import '@fontsource/unbounded/cyrillic-800.css';
import '@fontsource/unbounded/latin-500.css';
import '@fontsource/unbounded/latin-700.css';
import '@fontsource/unbounded/latin-800.css';
import '@fontsource/cormorant-garamond/cyrillic-500.css';
import '@fontsource/cormorant-garamond/cyrillic-600.css';
import '@fontsource/cormorant-garamond/cyrillic-500-italic.css';
import '@fontsource/cormorant-garamond/latin-500.css';
import '@fontsource/cormorant-garamond/latin-600.css';
import '@fontsource/cormorant-garamond/latin-500-italic.css';
import {continueRender, delayRender} from 'remotion';

const h = delayRender('fonts');
Promise.all([
  'Unbounded:500', 'Unbounded:700', 'Unbounded:800', 'Cormorant Garamond:500', 'Cormorant Garamond:600', 'italic Cormorant Garamond:500',
].map((s) => {
  const it = s.startsWith('italic ');
  const [fam, w] = s.replace('italic ', '').split(':');
  return document.fonts.load(`${it ? 'italic ' : ''}${w} 40px "${fam}"`, 'Різдво AZ');
})).then(() => document.fonts.ready).then(() => continueRender(h));

export const FONT = {
  display: '"Unbounded", sans-serif',
  serif: '"Cormorant Garamond", serif',
};
