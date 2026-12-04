import React from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/react';
import { InfoModal, useInfoModal } from './DashboardModals';
import { mockFetch } from '../../test/fetchMock';
import { expectNoA11yViolations } from '../../test/a11y';

afterEach(() => vi.unstubAllGlobals());

const Harness: React.FC<{ keyName?: string }> = ({ keyName }) => {
  const info = useInfoModal('team-a');
  return (
    <>
      <button type="button" onClick={() => void info.openConfigMapData('team-a', 'app-cfg', keyName)}>
        open
      </button>
      <InfoModal {...info.props} />
    </>
  );
};

describe('ConfigMap data dialog', () => {
  it('shows each key with its value as stored and marks the key a drawer asked for', async () => {
    const xml = '<?xml version="1.0"?>\n<server>\n  <port>8080</port>\n</server>';
    mockFetch([['GET /api/namespaces/team-a/configmaps/app-cfg/data', () => ({ data: { 'server.xml': xml, 'db.host': 'db.local' } })]]);
    render(<Harness keyName="db.host" />);
    fireEvent.click(screen.getByRole('button', { name: 'open' }));
    const dialog = await screen.findByRole('dialog');
    const block = (await within(dialog).findByRole('heading', { name: 'server.xml' })).closest('section')!;
    // Real line breaks, no JSON escapes.
    expect(block.querySelector('pre')!.textContent).toBe(xml);
    expect(dialog.textContent).not.toContain('\\n');
    expect(within(dialog).getByRole('heading', { name: 'db.host' }).closest('section')).toHaveAttribute('aria-current', 'true');
    expect(block).not.toHaveAttribute('aria-current');
    await expectNoA11yViolations(dialog);
  });
});
