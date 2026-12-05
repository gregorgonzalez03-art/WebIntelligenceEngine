import type { DesktopAPI } from './client.js';
import type { DesktopMethod } from './contracts.js';
const { contextBridge, ipcRenderer } = require('electron') as typeof import('electron');

function operation<M extends DesktopMethod>(method: M): DesktopAPI[M] {
  return ((input: unknown) => ipcRenderer.invoke('wie:' + method, input)) as DesktopAPI[M];
}

const api: DesktopAPI = {
  settings: operation('settings'), sessions: operation('sessions'), overview: operation('overview'),
  discoveries: operation('discoveries'), globalSearch: operation('globalSearch'),
  nameSession: operation('nameSession'),
  capture: operation('capture'), stop: operation('stop'), job: operation('job'), prepare: operation('prepare'),
  recover: operation('recover'), network: operation('network'), schema: operation('schema'),
  javascript: operation('javascript'), security: operation('security'), evidence: operation('evidence'),
  jsonBranch: operation('jsonBranch'), sourceSegment: operation('sourceSegment'),
  cancelAnalysis: operation('cancelAnalysis'), comparison: operation('comparison'), report: operation('report'), research: operation('research'),
  handoff: operation('handoff'), database: operation('database'), copy: operation('copy'),
  saveReport: operation('saveReport'), importReport: operation('importReport'),
  aiReports: operation('aiReports'), aiReport: operation('aiReport'),
};
contextBridge.exposeInMainWorld('wie', Object.freeze(api));
