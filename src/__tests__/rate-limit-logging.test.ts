import { describe, expect, it } from 'vitest';
import { routeTemplate } from '../rate-limit.js';

describe('routeTemplate', () => {
  it('keeps the call and hides record IDs and the query', () => {
    expect(routeTemplate('GET Example portal /fgt/EXAMPLESERIAL/api/v2/monitor/system/status?vdom=root')).toBe(
      'GET Example portal /fgt/{param}/api/v2/monitor/system/status'
    );
  });

  it('hides the serial after /devices/ and leaves other labels alone', () => {
    expect(routeTemplate('GET /devices/EXAMPLESERIAL/configbackups/setting')).toBe('GET /devices/{param}/configbackups/setting');
    expect(routeTemplate('GET /devices')).toBe('GET /devices');
  });
});
