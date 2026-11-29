/**
 * Every standard-module hash (`cas:sha256-<hex>` of a `chronolog/*` source) shipped since the
 * fuel-policy schema (v1) exists. Append-only: a log may have bound any of them with
 * `fuel: { mode: 'unmetered' }`, and standard modules are implicitly allowed to run unmetered, so
 * the set must never shrink between Chronolog versions. `fuel-policy.test.ts` fails when a
 * standard source changes and its new hash is not listed here.
 */
export const STD_MODULE_HASH_HISTORY: readonly string[] = [
  'cas:sha256-00fbe9dbc2897096dcb6ce8676c7df7f267fcd15c877da4c02619959d5fddb51',
  'cas:sha256-05dd22abc1c747af297ed11d042399296701f355275fcaa4af1ace31f3975f38',
  'cas:sha256-0658fce17c2aac4d12f14534ef18d7f967d0d0653180c729d43f63301ded7bda',
  'cas:sha256-084339fe0cd939b6147893247ecdc97fbfba33336d14ce1e2581e1d418b04801',
  'cas:sha256-09ba75249bd5f086ff63c60e73eee12c9fbd454353a9e510c4e51fe79f466a5d',
  'cas:sha256-188723d124b522a8a768084ff52361452af90c0f23e70a8b73f37ed4f6ee6c72',
  'cas:sha256-1be0af9a5727694d19eb4d48ab3d1f93e0b9bb56f858e565348be2d657cf2bea',
  'cas:sha256-212b353b3eddd71c1b64d7544caf1d217ead11199853f755f4462f3ccd3b2579',
  'cas:sha256-2ecfdf3c33ca2a3086236183e8a83ffc6af11cc7a4e4d073d574d3be9346323c',
  'cas:sha256-38beddba0215ea3e6123c0542b731bd61af680bd5fa8a459da3dadc91982edc6',
  'cas:sha256-397ce82b97b46e1f2a34e6c46acd4727b30fa275198642fcfdad1d73013f7b13',
  'cas:sha256-3b920363e6edad846c836ce787be4ef711fe7f1c5669926a2cb1f755742e1867',
  'cas:sha256-5d2748a9705157e8eaf60a384d2156e4e8854f4b023d952a95ced6370eb19399',
  'cas:sha256-6869a89471d3b5404371f9376c6eeea7251283807da236ab001b55d5abc34a89',
  'cas:sha256-79e5a2a86e253f1b042da0f6907f03dca3d286e97b34497820ed3e3357347e4c',
  'cas:sha256-7c6df20c4e6356dbbc4f5b6ab9fbb00d9e2caf14ec80feb517e68b5cc87dcc25',
  'cas:sha256-7ddf0f3b4502a6e01b415bc434bd84195f5d75bc1c58a633abf84630514a27bc',
  'cas:sha256-7de654bc7649d7be40479e3d382407a775b09a2c0c10b445ca1cbe60f3fe8e78',
  'cas:sha256-7e225f5b2c5a4f49b1af6bad32f022acc61f912367786002b1a8d9c19c8bf21b',
  'cas:sha256-83a7a1e5ddec60be29c0701240ac843879896e5305da3e787a23574d16da21b2',
  'cas:sha256-84fbf366df69c32e1c9a97705390613bcdf7422c0d36477e3d81aed32e3ee6df',
  'cas:sha256-8669873199a86408d42fb98b5aa3b4b68441c5f7137a7e1e1580b319291cd2f6',
  'cas:sha256-8e9a657f25ee72969c7924ba121feb0abd5a26da80e22ba926cfb9e6e0e6a7e7',
  'cas:sha256-9c4ae7371c2806dabeb836de4111824197dfc37b4a56c3ea94ea91f6f9d7dedd',
  'cas:sha256-9e60b72ef23c230b4d1d57ee174450e62a92b3f8a48fa5d8a7aba5afe60cce41',
  'cas:sha256-a10886c0d07ac3ae8e04237840a28473f1e2536ab2f7d98b1abf9f71ce1bdfbd',
  'cas:sha256-ab1d04d3207885b823b0bac86b33a14138463ecde5c782f1e0b6c424db2a85b4',
  'cas:sha256-b0a2fcabe15820b6794d4490e5e9425567b580d964e15756a75d506a8a977bed',
  'cas:sha256-bd3369a5f5f3ea473f4e094c14e10d38d8d493067fb291fe6f9846d2cb8006ed',
  'cas:sha256-be190dfa70ad1387bc330da6c529542fdd088bcbd69d1a6d006bd306dcfbdf9c',
  'cas:sha256-c93f5f373bc45b0773c88b6dc821e9de7ce6e0b7bdf772b8d239d5facb65b8b6',
  'cas:sha256-ccb14d68d66d8a8f0aeb0ab6e1967a8a4a4636e364742bcac82944fad2808b1b',
  'cas:sha256-d9970b25d331d308762048df861046b7b7d1cea210b768edc445985d6bb6b47d',
  'cas:sha256-da235814f05eb32cbeaaa4135cc9f1af048cf12d92114607588944d27498a723',
  'cas:sha256-edeb8b76bd6e0bcf80cfc773dc68f9915f34679f9bbcb1a8832e8144a299efc2',
]
