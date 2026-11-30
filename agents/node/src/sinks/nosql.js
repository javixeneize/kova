'use strict';

const agent = require('../agent');
const hook = require('../hook');
const { analyzeMongo } = require('./core');

const COLLECTION_METHODS = [
  'find',
  'findOne',
  'findOneAndUpdate',
  'findOneAndDelete',
  'findOneAndReplace',
  'updateOne',
  'updateMany',
  'deleteOne',
  'deleteMany',
  'countDocuments',
  'distinct',
  'aggregate',
];

function wrapCollectionMethod(proto, method, sinkPrefix) {
  if (!proto || typeof proto[method] !== 'function' || proto[method]._kovaWrapped) return;
  const orig = proto[method];
  function kovaMongoOp() {
    const docs = [];
    for (let i = 0; i < Math.min(arguments.length, 3); i += 1) {
      const arg = arguments[i];
      if (arg && typeof arg === 'object') docs.push(arg);
    }
    if (docs.length > 0) {
      agent.guarded((ctx) => analyzeMongo(ctx, docs, `${sinkPrefix}.${method}`));
    }
    return orig.apply(this, arguments);
  }
  kovaMongoOp._kovaWrapped = true;
  proto[method] = kovaMongoOp;
}

function patchMongoDb(mongodb) {
  if (!mongodb || !mongodb.Collection || !mongodb.Collection.prototype) return mongodb;
  for (const method of COLLECTION_METHODS) {
    wrapCollectionMethod(mongodb.Collection.prototype, method, 'mongodb.Collection');
  }
  return mongodb;
}

function patchMongoose(mongoose) {
  if (!mongoose) return mongoose;
  if (mongoose.Query && mongoose.Query.prototype) {
    for (const method of ['find', 'findOne', 'updateOne', 'updateMany', 'deleteOne', 'deleteMany', 'where']) {
      wrapCollectionMethod(mongoose.Query.prototype, method, 'mongoose.Query');
    }
  }
  if (mongoose.Model) {
    for (const method of ['find', 'findOne', 'updateOne', 'updateMany', 'deleteOne', 'deleteMany', 'aggregate']) {
      wrapCollectionMethod(mongoose.Model, method, 'mongoose.Model');
    }
  }
  return mongoose;
}

function install() {
  hook.registerModuleHook('mongodb', patchMongoDb);
  hook.registerModuleHook('mongoose', patchMongoose);
}

module.exports = {
  install,
  patchMongoDb,
  patchMongoose,
};
