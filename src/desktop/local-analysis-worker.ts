import { parentPort, workerData } from 'node:worker_threads';
import { failed } from './contracts.js';
import { DesktopService } from './service.js';

if (!parentPort) throw new Error('Local analysis worker requires a parent.');
const channel = parentPort;
const { root, repository, database } = workerData as ReturnType<DesktopService['analysisTarget']>;
const service = new DesktopService(root, repository);
if (service.handlers.settings({}).database !== database) service.selectDatabase(database);
channel.on('message', ({ method, input }: { method: 'comparison' | 'report'; input: unknown }) => {
  channel.postMessage(method === 'comparison' || method === 'report' ? service.dispatch(method, input) : failed(undefined));
});
