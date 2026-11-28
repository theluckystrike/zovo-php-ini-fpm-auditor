'use strict';
module.exports = {
  prefix: 'zovoPhpIniFpm',
  triesKey: 'zovoPhpIniFpm.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditPhpIniFpm', title: 'Audit PHP INI & FPM config', command: 'zovoPhpIniFpm.auditPhpIniFpm' },
    { id: 'diffPhpIniFpm', title: 'Compare two PHP INI configs', command: 'zovoPhpIniFpm.diffPhpIniFpm' },
    { id: 'exportPhpIniInventory', title: 'Export PHP INI config report', command: 'zovoPhpIniFpm.exportPhpIniInventory' },
  ],
};
