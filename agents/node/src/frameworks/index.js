'use strict';

const httpFw = require('./http');
const expressFw = require('./express');
const fastifyFw = require('./fastify');
const koaFw = require('./koa');
const nestjsFw = require('./nestjs');

function install() {
  httpFw.install();
  expressFw.install();
  fastifyFw.install();
  koaFw.install();
  nestjsFw.install();
}

module.exports = {
  install,
  http: httpFw,
  express: expressFw,
  fastify: fastifyFw,
  koa: koaFw,
  nestjs: nestjsFw,
};
