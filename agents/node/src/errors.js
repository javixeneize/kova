'use strict';

class KovaBlocked extends Error {
  constructor(finding) {
    const rule = (finding && finding.rule) || 'security-policy';
    const message = (finding && finding.message) || `Blocked by Kova (${rule})`;
    super(message);
    this.name = 'KovaBlocked';
    this.finding = finding || null;
    this.statusCode = 403;
    this.status = 403;
    this.isKovaBlocked = true;
    if (Error.captureStackTrace) {
      Error.captureStackTrace(this, KovaBlocked);
    }
  }
}

module.exports = { KovaBlocked };
