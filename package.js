Package.describe({
  name: 'paymoslabs:paymos',
  version: '1.0.0',
  summary: 'Paymos crypto payment gateway API client and webhook verifier for Meteor',
  git: 'https://github.com/Paymos-labs/meteor-paymos',
  documentation: 'README.md',
});

Package.onUse(function (api) {
  api.versionsFrom(['2.16', '3.0']);
  api.use('ecmascript');
  api.mainModule('src/index.js', 'server');
});

Package.onTest(function (api) {
  api.versionsFrom(['2.16', '3.0']);
  api.use(['ecmascript', 'tinytest', 'paymoslabs:paymos']);
  api.mainModule('tests/meteor-tinytest.js', 'server');
});
