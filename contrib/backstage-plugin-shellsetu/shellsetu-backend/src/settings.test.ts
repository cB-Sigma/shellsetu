import { mockServices } from '@backstage/backend-test-utils';
import { ConfigReader } from '@backstage/config';
import { readAllUsers } from './settings';

describe('readAllUsers', () => {
  it('normalises user references, and warns about groups and what is not a user', () => {
    const logger = mockServices.logger.mock();
    const users = readAllUsers(new ConfigReader({ shellsetu: { readAll: { users: ['grace', 'User:Default/Ada', 'group:default/x', 'a:b:c/d/e'], groups: ['sec-admins'] } } }), logger);
    expect(users).toEqual(['user:default/grace', 'user:default/ada']);
    expect(logger.warn.mock.calls.map(call => call[0])).toEqual([
      expect.stringContaining('readAll.groups is not supported'),
      expect.stringContaining('"group:default/x"'),
      expect.stringContaining('"a:b:c/d/e"'),
    ]);
  });
  it('is empty by default', () => {
    expect(readAllUsers(new ConfigReader({}), mockServices.logger.mock())).toEqual([]);
  });
});
