import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { expectNoA11yViolations } from '../test/a11y';
import type { SessionRecording } from '../services/api';
import { CastPlayerModal } from './CastPlayerModal';

const player = vi.hoisted(() => ({
  create: vi.fn(),
  pause: vi.fn(),
  dispose: vi.fn(),
  getCurrentTime: () => 0,
  addEventListener: () => {},
}));
vi.mock('asciinema-player', () => ({
  create: (...args: unknown[]) => {
    player.create(...args);
    return player;
  },
}));
vi.mock('asciinema-player/dist/bundle/asciinema-player.css', () => ({}));
vi.mock('./CastOutput', () => ({
  default: ({ cast }: { cast: string }) => <div data-testid="output">{cast}</div>,
}));
vi.mock('../services/api', () => ({
  getRecordingCast: async () => '{"version":2,"width":80,"height":24}\n[0.1,"o","hello"]',
  downloadRecordingCast: async () => {},
}));

const recording: SessionRecording = {
  id: 7,
  sessionId: 's',
  user: 'alice',
  cluster: 'prod',
  namespace: 'shop',
  pod: 'web-1',
  container: 'web',
  startedAt: '2026-12-11T10:00:00Z',
  durationMs: 60000,
  sizeBytes: 2048,
  truncated: false,
  requestId: 'r',
};

describe('CastPlayerModal', () => {
  it('switches between the player and the full output, pausing the player', async () => {
    const { baseElement } = render(<CastPlayerModal recording={recording} onClose={() => {}} />);
    const outputTab = await screen.findByRole('button', { name: 'Full output' });
    await vi.waitFor(() => expect(player.create).toHaveBeenCalled()); // the player mounts a frame after the cast loads
    expect(screen.getByRole('group', { name: 'Playback speed' })).toBeInTheDocument();

    fireEvent.click(outputTab);
    expect(player.pause).toHaveBeenCalled();
    expect(await screen.findByTestId('output')).toHaveTextContent('hello');
    expect(screen.queryByRole('group', { name: 'Playback speed' })).not.toBeInTheDocument();
    await expectNoA11yViolations(baseElement);

    fireEvent.click(screen.getByRole('button', { name: 'Play' }));
    expect(screen.queryByTestId('output')).not.toBeInTheDocument();
    expect(screen.getByRole('group', { name: 'Playback speed' })).toBeInTheDocument();
  });
});
