import React from 'react';
import {Composition, Still} from 'remotion';
import {Overlay} from './Overlay';
import {Cover} from './Cover';
import {FPS, DURATION_S} from './timeline';

export const Root: React.FC = () => (
  <>
    <Composition id="Overlay" component={Overlay} width={1080} height={1920} fps={FPS} durationInFrames={DURATION_S * FPS} />
    <Composition id="Preview" component={Overlay} width={1080} height={1920} fps={FPS} durationInFrames={DURATION_S * FPS} defaultProps={{withVideo: true}} />
    <Still id="Cover" component={Cover} width={1080} height={1920} />
  </>
);
