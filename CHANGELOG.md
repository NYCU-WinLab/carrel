# Changelog

## [0.40.0](https://github.com/zyx-tw/carrel/compare/v0.39.1...v0.40.0) (2026-12-05)


### Features

* switch nested_virt on an existing VM through machine_resize ([#1483](https://github.com/zyx-tw/carrel/issues/1483)) ([f66cc11](https://github.com/zyx-tw/carrel/commit/f66cc11eae051aedb60fc5f2b281ddf082762cb3))

## [0.39.1](https://github.com/NYCU-WinLab/carrel/compare/v0.39.0...v0.39.1) (2026-12-05)


### Bug fixes

* clean up leftovers of a failed or interrupted data-disk branch ([#1471](https://github.com/NYCU-WinLab/carrel/issues/1471)) ([df4c43e](https://github.com/NYCU-WinLab/carrel/commit/df4c43e6b0dae58329a2c55867a462f6ef2f1653))
* **deploy:** remove the unpacked release when the deploy ends ([#1472](https://github.com/NYCU-WinLab/carrel/issues/1472)) ([c78c850](https://github.com/NYCU-WinLab/carrel/commit/c78c850cedf8658003c1047698a824fa0eaf6112))
* show data_disk_gb in machine summaries ([#1475](https://github.com/NYCU-WinLab/carrel/issues/1475)) ([8269058](https://github.com/NYCU-WinLab/carrel/commit/82690586ce0b55e9b4201e496a9b93ce9c9327e1))

## [0.39.0](https://github.com/NYCU-WinLab/carrel/compare/v0.38.0...v0.39.0) (2026-12-05)


### Features

* **database:** branch a data-disk database as a clean VM with a copy of its data disk ([#1466](https://github.com/NYCU-WinLab/carrel/issues/1466)) ([424edfa](https://github.com/NYCU-WinLab/carrel/commit/424edfaecb62508e026283ffad23cd5f892077c6))


### Bug fixes

* a key copied into a machine record opens only that machine on the jump host ([#1465](https://github.com/NYCU-WinLab/carrel/issues/1465)) ([b33b116](https://github.com/NYCU-WinLab/carrel/commit/b33b11667ef9b3baef6f8e3fe529ad71bfdad93a))
* **database:** wait for the cluster to stop before moving it to the data disk ([#1467](https://github.com/NYCU-WinLab/carrel/issues/1467)) ([34b519a](https://github.com/NYCU-WinLab/carrel/commit/34b519a45101458e19fe3f2ebc0ac27542c6b866))
* log gateway send failures once and stop retrying on shutdown ([#1461](https://github.com/NYCU-WinLab/carrel/issues/1461)) ([a19ea6d](https://github.com/NYCU-WinLab/carrel/commit/a19ea6d916bdfe2867fe1398c9cd6be60c71bba0))

## [0.38.0](https://github.com/NYCU-WinLab/carrel/compare/v0.37.0...v0.38.0) (2026-12-05)


### Features

* **carrel:** machine_reset_access sends the CA and records it ([#1453](https://github.com/NYCU-WinLab/carrel/issues/1453)) ([60dc7c8](https://github.com/NYCU-WinLab/carrel/commit/60dc7c80f8df4ecfcc457c29c3b737c5e59af74b))


### Bug fixes

* log private site reconcile failures below WARN when expected ([#1457](https://github.com/NYCU-WinLab/carrel/issues/1457)) ([e38043b](https://github.com/NYCU-WinLab/carrel/commit/e38043b7a8656613c35b55f759607c639c2ab82f))

## [0.37.0](https://github.com/NYCU-WinLab/carrel/compare/v0.36.0...v0.37.0) (2026-12-05)


### Features

* **node:** reset_access installs the lab CA files ([#1450](https://github.com/NYCU-WinLab/carrel/issues/1450)) ([60f8f01](https://github.com/NYCU-WinLab/carrel/commit/60f8f01a32bcfea1401fe92b60a54b02b191c545))
* **node:** reset_user_data can write extra files ([#1447](https://github.com/NYCU-WinLab/carrel/issues/1447)) ([6af3897](https://github.com/NYCU-WinLab/carrel/commit/6af3897e971fdcd458c0b612afae495f1a3944fb))


### Bug fixes

* **carrel:** make certificate login work on new guests ([#1449](https://github.com/NYCU-WinLab/carrel/issues/1449)) ([e248af6](https://github.com/NYCU-WinLab/carrel/commit/e248af6585d338afbe79604da77c684deea0c28d))
* **node-agent:** keep both CA drop-ins last in a reset ([#1452](https://github.com/NYCU-WinLab/carrel/issues/1452)) ([6b1bb10](https://github.com/NYCU-WinLab/carrel/commit/6b1bb10eb92759fac7115361ed07059457978902))

## [0.36.0](https://github.com/NYCU-WinLab/carrel/compare/v0.35.0...v0.36.0) (2026-12-05)


### Features

* **node-agent:** copy only a parent database's data disk ([#1437](https://github.com/NYCU-WinLab/carrel/issues/1437)) ([2757427](https://github.com/NYCU-WinLab/carrel/commit/2757427e46a935013a40b8784d1e2cf5d7c0a42c))

## [0.35.0](https://github.com/NYCU-WinLab/carrel/compare/v0.34.0...v0.35.0) (2026-12-05)


### Features

* **node-agent:** pin the instance id of new vms ([#1438](https://github.com/NYCU-WinLab/carrel/issues/1438)) ([7667ffb](https://github.com/NYCU-WinLab/carrel/commit/7667ffbfcfebd325f0db21d5cf2b760c31c1879a)), closes [#1375](https://github.com/NYCU-WinLab/carrel/issues/1375)


### Bug fixes

* **certificates:** back off tenant and grant certificate renewal after a failure ([#1436](https://github.com/NYCU-WinLab/carrel/issues/1436)) ([133f4a7](https://github.com/NYCU-WinLab/carrel/commit/133f4a742c4ccbda9a48dc111929feb60d76b2d0)), closes [#1435](https://github.com/NYCU-WinLab/carrel/issues/1435)
* **network:** return frag-needed to lab guests on other nodes ([#1433](https://github.com/NYCU-WinLab/carrel/issues/1433)) ([e36c924](https://github.com/NYCU-WinLab/carrel/commit/e36c924534e3c2420d47df4a53b48a2c7addddc5))

## [0.34.0](https://github.com/NYCU-WinLab/carrel/compare/v0.33.0...v0.34.0) (2026-12-04)


### Features

* **carrel:** add a guest access endpoint for login-time checks ([#1403](https://github.com/NYCU-WinLab/carrel/issues/1403)) ([67df84e](https://github.com/NYCU-WinLab/carrel/commit/67df84e5e2ad984d1d1dd1cf9250b511d0d3c53d))
* **carrel:** add a jump access endpoint for login-time checks ([#1404](https://github.com/NYCU-WinLab/carrel/issues/1404)) ([994c2be](https://github.com/NYCU-WinLab/carrel/commit/994c2bea93b0a8d3d855f1ea9f5b8a620303eacb))
* **certificates:** count the certificate budget per registered domain ([#1410](https://github.com/NYCU-WinLab/carrel/issues/1410)) ([b7da147](https://github.com/NYCU-WinLab/carrel/commit/b7da147fa97a1fa7beeba55ddf051d75836d3953))
* **database:** keep the Postgres data directory on a separate data disk ([#1402](https://github.com/NYCU-WinLab/carrel/issues/1402)) ([a9b10d1](https://github.com/NYCU-WinLab/carrel/commit/a9b10d1e7841a460b53b88e26eae2d9a8100dddc))
* **images:** bind a tenant image to the site it was imported into ([#1414](https://github.com/NYCU-WinLab/carrel/issues/1414)) ([92fcece](https://github.com/NYCU-WinLab/carrel/commit/92fceceda8ab7b1ea01ef973df6bcd47a1f2ca7a))
* keep and restore the meta snippet with the cloud-init files ([#1425](https://github.com/NYCU-WinLab/carrel/issues/1425)) ([8a5b3bd](https://github.com/NYCU-WinLab/carrel/commit/8a5b3bd574e0687119cc9eb07f10ada1ef1632b5))
* machine_reset_access changes the pinned instance id explicitly ([#1431](https://github.com/NYCU-WinLab/carrel/issues/1431)) ([645677b](https://github.com/NYCU-WinLab/carrel/commit/645677b9a33f958694da62303e85051b00455f0c))
* **networks:** bind a private network to one site ([#1420](https://github.com/NYCU-WinLab/carrel/issues/1420)) ([3d9b9c7](https://github.com/NYCU-WinLab/carrel/commit/3d9b9c7be6f0553fd2dfb273a75c6ca3a0abe8d9))
* **node-agent:** write a meta snippet with a pinned instance id for new VMs ([#1401](https://github.com/NYCU-WinLab/carrel/issues/1401)) ([13d1256](https://github.com/NYCU-WinLab/carrel/commit/13d12566bbec72f911df4cbb99c4985cc4914df5))
* **scripts:** add guest-access.py for AuthorizedPrincipalsCommand and AuthorizedKeysCommand ([#1413](https://github.com/NYCU-WinLab/carrel/issues/1413)) ([0e37500](https://github.com/NYCU-WinLab/carrel/commit/0e375002ec5b63e5853c7f14617bab0a64da7764))
* **scripts:** add jump-access.py for the jump host's AuthorizedKeysCommand ([#1424](https://github.com/NYCU-WinLab/carrel/issues/1424)) ([57f303b](https://github.com/NYCU-WinLab/carrel/commit/57f303b4b2cc05dc6b8a0bbc073e7f3abd39103f))
* **scripts:** make templates ask the control plane at login ([#1422](https://github.com/NYCU-WinLab/carrel/issues/1422)) ([b572071](https://github.com/NYCU-WinLab/carrel/commit/b57207188e6fd1608b38149a18b912dafa037805))
* **scripts:** make the jump host ask the control plane at login ([#1428](https://github.com/NYCU-WinLab/carrel/issues/1428)) ([318a903](https://github.com/NYCU-WinLab/carrel/commit/318a90306d25c165a87c412aec8f5fc1863ac9ce))
* **sites:** enforce site access in usableSites ([#1427](https://github.com/NYCU-WinLab/carrel/issues/1427)) ([9b069fd](https://github.com/NYCU-WinLab/carrel/commit/9b069fd93aeda7c4171cb16366a8a30ee106d5d5))
* **sites:** record the site on ports, public IPs and domains ([#1423](https://github.com/NYCU-WinLab/carrel/issues/1423)) ([b5dc46d](https://github.com/NYCU-WinLab/carrel/commit/b5dc46decb145c0d228645600f3ee4b3bfa4e512))
* **sites:** show site access in catalog_get ([#1429](https://github.com/NYCU-WinLab/carrel/issues/1429)) ([0aec4d8](https://github.com/NYCU-WinLab/carrel/commit/0aec4d8a3644d642c1d8fa038d50e944856bdb88))
* **sites:** site access rule type and storage ([#1426](https://github.com/NYCU-WinLab/carrel/issues/1426)) ([4fc46f3](https://github.com/NYCU-WinLab/carrel/commit/4fc46f36f73ba0319f9f568cd084ca8a503ef008))
* **sites:** site_access_set tool and site requests ([#1430](https://github.com/NYCU-WinLab/carrel/issues/1430)) ([29688f5](https://github.com/NYCU-WinLab/carrel/commit/29688f59f7d469c401aa5c58abc65271c0e0ff39))


### Bug fixes

* **agent:** refuse .. in the raw -config path before filepath.Dir ([#1352](https://github.com/NYCU-WinLab/carrel/issues/1352)) ([9a101c3](https://github.com/NYCU-WinLab/carrel/commit/9a101c38ac6661abc17f289bc62c9cd33b1bf077))
* **machines:** create full clones so migrate is a direct move ([#1383](https://github.com/NYCU-WinLab/carrel/issues/1383)) ([62a33e9](https://github.com/NYCU-WinLab/carrel/commit/62a33e94f8491f6bce6e20f4cd292641af9dd579))
* **quota:** sum compute over lab sites, keep private sites separate ([#1419](https://github.com/NYCU-WinLab/carrel/issues/1419)) ([c4cfda7](https://github.com/NYCU-WinLab/carrel/commit/c4cfda73be8e5210b6347bf32a79816ee4af178d))
* **sites:** admit a move and show ipv6 on the machine's own site ([#1412](https://github.com/NYCU-WinLab/carrel/issues/1412)) ([f9d9052](https://github.com/NYCU-WinLab/carrel/commit/f9d9052fc70c770a81d553a5f6c7db5c5febead4)), closes [#1405](https://github.com/NYCU-WinLab/carrel/issues/1405)

## [0.33.0](https://github.com/NYCU-WinLab/carrel/compare/v0.32.1...v0.33.0) (2026-12-04)


### Features

* **domains:** serve SRV names on a site with no gateway ([#1313](https://github.com/NYCU-WinLab/carrel/issues/1313)) ([38954cb](https://github.com/NYCU-WinLab/carrel/commit/38954cbe39cdad1a2a735e52e2ba7038a94cd2bf))
* **plugins:** forget an orphan plugin record, and keep its VMID from reuse ([#1318](https://github.com/NYCU-WinLab/carrel/issues/1318)) ([4fdf61d](https://github.com/NYCU-WinLab/carrel/commit/4fdf61da34ac0cd7d5ad3630f72fed160463d08f))
* **sites:** keep the private site marks on the backup host ([#1326](https://github.com/NYCU-WinLab/carrel/issues/1326)) ([af350fc](https://github.com/NYCU-WinLab/carrel/commit/af350fc96815d736d6221c189890f92fcce60108))
* **sites:** show the off-site copy of the site marks in the approval result ([#1342](https://github.com/NYCU-WinLab/carrel/issues/1342)) ([ae12d4d](https://github.com/NYCU-WinLab/carrel/commit/ae12d4d33b6c14e6f6ef5a569648b494ff10c8d3))
* **telemetry:** report carrel.backup.age for a no-backup alert ([#1325](https://github.com/NYCU-WinLab/carrel/issues/1325)) ([d02e4a5](https://github.com/NYCU-WinLab/carrel/commit/d02e4a59ef7889275af6e72c481acc1bd7b645e9))


### Bug fixes

* a failure names the site recorded before the backend call, not a reused VMID's ([#1311](https://github.com/NYCU-WinLab/carrel/issues/1311)) ([b38a694](https://github.com/NYCU-WinLab/carrel/commit/b38a694544fa9033ade079dc13e85bc2175b1249))
* **agent:** bound the console stream recheck's store read and cancel it with the stream ([#1356](https://github.com/NYCU-WinLab/carrel/issues/1356)) ([92c659b](https://github.com/NYCU-WinLab/carrel/commit/92c659b2a5feba23ed7a583826da53233caf9402))
* **agent:** end console streams when the agent is no longer allowed ([#1331](https://github.com/NYCU-WinLab/carrel/issues/1331)) ([ae1489f](https://github.com/NYCU-WinLab/carrel/commit/ae1489fb83c83fe20fb3852e10aee66ef6f7a85a))
* **agent:** refuse .. in -pair -config, cover the review gaps, document ACL and 0775 ([#1332](https://github.com/NYCU-WinLab/carrel/issues/1332)) ([#1340](https://github.com/NYCU-WinLab/carrel/issues/1340)) ([4e8b0b5](https://github.com/NYCU-WinLab/carrel/commit/4e8b0b51e49ba12bc95794062038f4cce7da46e5))
* **agent:** trust only the user's own directory and key in -pair ([#1328](https://github.com/NYCU-WinLab/carrel/issues/1328)) ([91d4e0a](https://github.com/NYCU-WinLab/carrel/commit/91d4e0a1807afe6f16302ee776bdbd3d6b1cad8b))
* **backup:** compare CD-ROM media, fail lasting removal refusals, drop Sys.Audit ([#1321](https://github.com/NYCU-WinLab/carrel/issues/1321)) ([254da3c](https://github.com/NYCU-WinLab/carrel/commit/254da3c304983ae7d63482b35897623ec37ba9ce))
* **backup:** prune finished run files after 30 days ([#1327](https://github.com/NYCU-WinLab/carrel/issues/1327)) ([0e15ee9](https://github.com/NYCU-WinLab/carrel/commit/0e15ee9742c7ba5cfb828a888acdb99e6c546513))
* **backup:** queue a scheduled run only for a ready machine on a node with the plugin, and leave room in the queue ([#1249](https://github.com/NYCU-WinLab/carrel/issues/1249)) ([#1320](https://github.com/NYCU-WinLab/carrel/issues/1320)) ([008b236](https://github.com/NYCU-WinLab/carrel/commit/008b236b9522b6f3ebfe73b5a868cedcb22a5995))
* **backup:** read each backed-up secret through one open file ([#1322](https://github.com/NYCU-WinLab/carrel/issues/1322)) ([fd7908c](https://github.com/NYCU-WinLab/carrel/commit/fd7908c72bbe0fef3d6ce17f9821edba65f550d4))
* **database:** a branch removes only the client files the reporter wrote ([#1305](https://github.com/NYCU-WinLab/carrel/issues/1305)) ([03919ae](https://github.com/NYCU-WinLab/carrel/commit/03919aee371e756e8400de7fa95f2f2bf6fb3fcf))
* **database:** a branch's first boot names its parent's VMID ([#1360](https://github.com/NYCU-WinLab/carrel/issues/1360)) ([2c446df](https://github.com/NYCU-WinLab/carrel/commit/2c446dff1e90b05bc0e418afcbfe55711c40aecf))
* **database:** refuse a client whose reporter never asks for certificates ([#1359](https://github.com/NYCU-WinLab/carrel/issues/1359)) ([2a2ab30](https://github.com/NYCU-WinLab/carrel/commit/2a2ab3034c6d8bfb9cef35949b9d64efa3cc3b37))
* **deploy:** check every template against node storage before clearing installed.json ([#1310](https://github.com/NYCU-WinLab/carrel/issues/1310)) ([9206074](https://github.com/NYCU-WinLab/carrel/commit/9206074096705aae37c048b880df1a0bfce47dd5))
* **entry:** accept the private entry on the uplink as well as the underlay ([#1336](https://github.com/NYCU-WinLab/carrel/issues/1336)) ([e5a5513](https://github.com/NYCU-WinLab/carrel/commit/e5a55133fa5daa1e5d07ec354c4c012bcee59124))
* **freeze:** name a disabled storage when the thaw's backup list fails ([#1263](https://github.com/NYCU-WinLab/carrel/issues/1263)) ([#1319](https://github.com/NYCU-WinLab/carrel/issues/1319)) ([16bcd58](https://github.com/NYCU-WinLab/carrel/commit/16bcd58bc3993da97aaeb066f6d05330b70ed1e7))
* **guest:** ask for database certificates again after a CA rotation ([#1350](https://github.com/NYCU-WinLab/carrel/issues/1350)) ([87389be](https://github.com/NYCU-WinLab/carrel/commit/87389bebdba5e1bd18cb06c8de0853cefa06dd81))
* **guest:** end the database sessions a revoke no longer allows ([#1349](https://github.com/NYCU-WinLab/carrel/issues/1349)) ([423b97f](https://github.com/NYCU-WinLab/carrel/commit/423b97f6034f044450c2ad6b0bdd5cfb5536b17c))
* **guest:** read only the certificate rules when ending sessions ([#1361](https://github.com/NYCU-WinLab/carrel/issues/1361)) ([19c8b76](https://github.com/NYCU-WinLab/carrel/commit/19c8b76bfd531f1d3c259f588c0390dffc1b2d5f))
* **ipv6:** leave the tunnel's default route to the watchdog on ifreload ([#1312](https://github.com/NYCU-WinLab/carrel/issues/1312)) ([82c582c](https://github.com/NYCU-WinLab/carrel/commit/82c582cfb1f9396c1da6d0f46a769ffb7583d7f3))
* **netbox:** carry no response body in an error, only the status ([#1309](https://github.com/NYCU-WinLab/carrel/issues/1309)) ([444b4e2](https://github.com/NYCU-WinLab/carrel/commit/444b4e2db32cd18ea055a2555f654146ac0f748b))
* **node-agent:** load a deny-all site table when a star is refused and keep the saved state ([#1339](https://github.com/NYCU-WinLab/carrel/issues/1339)) ([a2007d4](https://github.com/NYCU-WinLab/carrel/commit/a2007d416e7ec5ba04e07f461b44041edeff979f))
* **node-agent:** validate entry interfaces before writing reconcile.pending ([#1357](https://github.com/NYCU-WinLab/carrel/issues/1357)) ([4553a29](https://github.com/NYCU-WinLab/carrel/commit/4553a29631be563b2d70454c0855608324ebdb12))
* **node-agent:** wait for the nbd size before reading guest partitions ([#1316](https://github.com/NYCU-WinLab/carrel/issues/1316)) ([92afa06](https://github.com/NYCU-WinLab/carrel/commit/92afa0654460e06702827a2057a5eb8ebdcd5b88))
* **pairing:** split the limiter by family, key IPv6 by /56, sweep once per interval ([#1330](https://github.com/NYCU-WinLab/carrel/issues/1330)) ([6674d13](https://github.com/NYCU-WinLab/carrel/commit/6674d13f32e856733f815f52bff35db5ab51742a)), closes [#1150](https://github.com/NYCU-WinLab/carrel/issues/1150)
* **reconcile:** report another site's down first node instead of failing the pass ([#1335](https://github.com/NYCU-WinLab/carrel/issues/1335)) ([c47aa20](https://github.com/NYCU-WinLab/carrel/commit/c47aa20278ab24e75235babff198983c9c57ad2b))
* reject non-TLS logins for roles with a certificate rule ([#1358](https://github.com/NYCU-WinLab/carrel/issues/1358)) ([d9c8459](https://github.com/NYCU-WinLab/carrel/commit/d9c845936dcc614f8a0497a01d25fbac2c03b045))
* **services:** a tenant at service_gb can redeploy ([#1345](https://github.com/NYCU-WinLab/carrel/issues/1345)) ([78485cf](https://github.com/NYCU-WinLab/carrel/commit/78485cf5d6a7156c5f6841e6e8ee6b24746119f9))
* **services:** keep a pruned service version charged as a removed record ([#1362](https://github.com/NYCU-WinLab/carrel/issues/1362)) ([f6a4f21](https://github.com/NYCU-WinLab/carrel/commit/f6a4f21fa9ce995dc5220be290c058d24f5f0239))
* **sites:** keep the restore hold when a node misses the release ([#1323](https://github.com/NYCU-WinLab/carrel/issues/1323)) ([938fc1b](https://github.com/NYCU-WinLab/carrel/commit/938fc1bf0618e6e337be0158090a58538711bdc6))
* **sites:** pass ICMP frag-needed for allowed site flows ([#1341](https://github.com/NYCU-WinLab/carrel/issues/1341)) ([cf08915](https://github.com/NYCU-WinLab/carrel/commit/cf089159ac001ed1fd86fd5c13681ed8f2d695dd))
* **sites:** refuse an image with ports on a private site ([#1337](https://github.com/NYCU-WinLab/carrel/issues/1337)) ([8a245e0](https://github.com/NYCU-WinLab/carrel/commit/8a245e011da5b6f830435184b42b4adbd26295e4))
* **sites:** send network_access explicitly and keep DNAT targets in the owner's /24 ([#1333](https://github.com/NYCU-WinLab/carrel/issues/1333)) ([a4fd66f](https://github.com/NYCU-WinLab/carrel/commit/a4fd66f2a18f1a192ec19e39381964fb9d4583fe))
* **sites:** show a held private site as held ([#1324](https://github.com/NYCU-WinLab/carrel/issues/1324)) ([e4e7ed3](https://github.com/NYCU-WinLab/carrel/commit/e4e7ed3d68c4c33e19ad91648f657d8356866b95))
* **svc-init:** a chatty service no longer waits on the serial console ([#1346](https://github.com/NYCU-WinLab/carrel/issues/1346)) ([42ba146](https://github.com/NYCU-WinLab/carrel/commit/42ba1468fbc9f9d33f839a4f8fbb67ec5c43698c))
* **svc:** allow GitLab registry credentials and keep clearer pull errors ([#1344](https://github.com/NYCU-WinLab/carrel/issues/1344)) ([771afb0](https://github.com/NYCU-WinLab/carrel/commit/771afb052bd84d0278f8c024fe795ae446fececb))

## [0.32.1](https://github.com/NYCU-WinLab/carrel/compare/v0.32.0...v0.32.1) (2026-12-04)


### Bug fixes

* refuse forgetting an unknown backup storage, write dropped ranges once ([#1304](https://github.com/NYCU-WinLab/carrel/issues/1304)) ([8cfadc4](https://github.com/NYCU-WinLab/carrel/commit/8cfadc401af0bb20f4c39b10c89563b8b3d93e70))
* **templates:** replace an unfinished import, recheck storage before unchanged ([#1303](https://github.com/NYCU-WinLab/carrel/issues/1303)) ([390ac00](https://github.com/NYCU-WinLab/carrel/commit/390ac006dd8e68d2c0472535c2af1269eb8c3a2f))

## [0.32.0](https://github.com/NYCU-WinLab/carrel/compare/v0.31.0...v0.32.0) (2026-12-04)


### Features

* run a site with no public address ([#1283](https://github.com/NYCU-WinLab/carrel/issues/1283)) ([f9f9630](https://github.com/NYCU-WinLab/carrel/commit/f9f96307e32041ee622260a9582327af1203034a))


### Bug fixes

* **alumni:** change nothing when the client cannot view a member group ([#1299](https://github.com/NYCU-WinLab/carrel/issues/1299)) ([c2147dc](https://github.com/NYCU-WinLab/carrel/commit/c2147dc9a6ebfaa203d4ac64c809a8f541aa253f))
* **auth:** parse authorize query strictly and tighten read-only test ([#474](https://github.com/NYCU-WinLab/carrel/issues/474)) ([0bb6766](https://github.com/NYCU-WinLab/carrel/commit/0bb6766e5481f27f572d508d3fc586e3b6205658))
* lock local deploys and check a copied config before its CA file exists ([#1274](https://github.com/NYCU-WinLab/carrel/issues/1274)) ([#1286](https://github.com/NYCU-WinLab/carrel/issues/1286)) ([2caa804](https://github.com/NYCU-WinLab/carrel/commit/2caa804dbac4855c3ba72a6bbd9fa9fa6b0dd149))
* quote database role names on the guest, and give carrel-backup its working directory ([#1296](https://github.com/NYCU-WinLab/carrel/issues/1296)) ([badff54](https://github.com/NYCU-WinLab/carrel/commit/badff54e3d74249e027e4f246391e2734a862a8f))
* recheck console access, and close the gaps of sites with no public address ([#1287](https://github.com/NYCU-WinLab/carrel/issues/1287)) ([8a2deb0](https://github.com/NYCU-WinLab/carrel/commit/8a2deb0f78f44772b60bca1b292c1f1f45663f7d))
* reconcile before an imported guest is verified ([#1231](https://github.com/NYCU-WinLab/carrel/issues/1231)) ([#1297](https://github.com/NYCU-WinLab/carrel/issues/1297)) ([5c240c9](https://github.com/NYCU-WinLab/carrel/commit/5c240c97cbaea92f786562a5a4344f9f0b2bafbb))
* refuse the no-tenant reconcile when a node without a revision runs tenant guests ([#806](https://github.com/NYCU-WinLab/carrel/issues/806)) ([#1300](https://github.com/NYCU-WinLab/carrel/issues/1300)) ([48a643c](https://github.com/NYCU-WinLab/carrel/commit/48a643cd3649e760fe776f5c6b8eb34e4d15e6d3))
* refuse to settle a plugin record from another site ([#1068](https://github.com/NYCU-WinLab/carrel/issues/1068)) ([b1bb389](https://github.com/NYCU-WinLab/carrel/commit/b1bb389360f35f8ed791beb04488934ce7da5ae8))

## [0.31.0](https://github.com/NYCU-WinLab/carrel/compare/v0.30.0...v0.31.0) (2026-12-03)


### Features

* say in catalog_get which handbook row turns each feature on ([#1254](https://github.com/NYCU-WinLab/carrel/issues/1254)) ([#1279](https://github.com/NYCU-WinLab/carrel/issues/1279)) ([7dca9fd](https://github.com/NYCU-WinLab/carrel/commit/7dca9fde2ebd2052bdac7482791b12c6ca54f83c))


### Bug fixes

* serve a new origin certificate without waiting for 2 maintenance passes ([#1253](https://github.com/NYCU-WinLab/carrel/issues/1253)) ([#1281](https://github.com/NYCU-WinLab/carrel/issues/1281)) ([505446e](https://github.com/NYCU-WinLab/carrel/commit/505446ed5e1a3fa429742348736ea452836f7908))

## [0.30.0](https://github.com/NYCU-WinLab/carrel/compare/v0.29.0...v0.30.0) (2026-12-03)


### Features

* a minimal site config with no WinLab defaults ([#1267](https://github.com/NYCU-WinLab/carrel/issues/1267)) ([23fcc6c](https://github.com/NYCU-WinLab/carrel/commit/23fcc6cbb75e0d5d506f7fd48477c3eb37d7b40b))
* install a release on the first exit node with install.sh --release ([#1272](https://github.com/NYCU-WinLab/carrel/issues/1272)) ([458ad0b](https://github.com/NYCU-WinLab/carrel/commit/458ad0b6552bafb2d915cff089faa43d8515dc2a))
* **install:** ship the default image with each release ([#1276](https://github.com/NYCU-WinLab/carrel/issues/1276)) ([14c361c](https://github.com/NYCU-WinLab/carrel/commit/14c361c15a3faa6965007bfd0161d2b8d15bef04))

## [0.29.0](https://github.com/NYCU-WinLab/carrel/compare/v0.28.0...v0.29.0) (2026-12-02)


### Features

* **database:** copy a branch's disk outside the writer ([#1264](https://github.com/NYCU-WinLab/carrel/issues/1264)) ([926303e](https://github.com/NYCU-WinLab/carrel/commit/926303eaba15e32eba22f61cb36c29697cec8b44))

## [0.28.0](https://github.com/NYCU-WinLab/carrel/compare/v0.27.0...v0.28.0) (2026-12-02)


### Features

* **backup:** daily backups of running machines, as a plugin ([#1248](https://github.com/NYCU-WinLab/carrel/issues/1248)) ([2015cfc](https://github.com/NYCU-WinLab/carrel/commit/2015cfc773c8c10c742009fb0e5c8382a7d9f67c))
* **database:** branch a database machine with machine_create database.branch_of ([#1259](https://github.com/NYCU-WinLab/carrel/issues/1259)) ([998abf0](https://github.com/NYCU-WinLab/carrel/commit/998abf063a1c04c27b15488b5890ab5d9b230111))
* **database:** client certificates for databases, from a carrel CA ([#1257](https://github.com/NYCU-WinLab/carrel/issues/1257)) ([ae57cd1](https://github.com/NYCU-WinLab/carrel/commit/ae57cd1f63c8af469668baefa43f039f73db4e48))
* **database:** machine_create makes a PostgreSQL VM with database ([#1250](https://github.com/NYCU-WinLab/carrel/issues/1250)) ([b96f766](https://github.com/NYCU-WinLab/carrel/commit/b96f766fdb24d3478265fd3104a4d7bacd2f2c07))
* **freeze:** keep thawing from a backup storage the site moved away from ([#1262](https://github.com/NYCU-WinLab/carrel/issues/1262)) ([0d9ba83](https://github.com/NYCU-WinLab/carrel/commit/0d9ba83eb91b6abf6b509f1ff558ff3a66a6d8a6))


### Bug fixes

* **restore:** hold private sites until an admin reapplies revocations ([#1245](https://github.com/NYCU-WinLab/carrel/issues/1245)) ([f979437](https://github.com/NYCU-WinLab/carrel/commit/f979437a818b7db2c02785508ec110a50f0301af))

## [0.27.0](https://github.com/NYCU-WinLab/carrel/compare/v0.26.0...v0.27.0) (2026-12-02)


### Features

* **alumni:** suspend a tenant after its grace, and check project tenants ([#1228](https://github.com/NYCU-WinLab/carrel/issues/1228)) ([f318bd4](https://github.com/NYCU-WinLab/carrel/commit/f318bd42f9d33f26e3ffdae7586f7f21cdb1bce6))
* **import:** grant the guest's names and ports in the same machine_import ([#1225](https://github.com/NYCU-WinLab/carrel/issues/1225)) ([62d57f2](https://github.com/NYCU-WinLab/carrel/commit/62d57f2f20ecf591ae4cf5799291aff111b7ffe3))
* **infra:** let the control plane reach import sources on private addresses ([#1226](https://github.com/NYCU-WinLab/carrel/issues/1226)) ([afc017e](https://github.com/NYCU-WinLab/carrel/commit/afc017eb27156b773b91470c00f58f8f0334c7ef))
* **origin:** serve a placed origin pair on a site with no DNS provider ([#1230](https://github.com/NYCU-WinLab/carrel/issues/1230)) ([526589a](https://github.com/NYCU-WinLab/carrel/commit/526589abe882385c3610b92b6c87f503a48d232f))


### Bug fixes

* **access:** name the tenant, machine, actor and key count in the reset notice ([#1223](https://github.com/NYCU-WinLab/carrel/issues/1223)) ([db7ebb8](https://github.com/NYCU-WinLab/carrel/commit/db7ebb88119cc1263b54d017ed6da37be6985e04)), closes [#821](https://github.com/NYCU-WinLab/carrel/issues/821)
* **backup:** keep the private site CA and telemetry token, and write the restore steps ([#1235](https://github.com/NYCU-WinLab/carrel/issues/1235)) ([56799d5](https://github.com/NYCU-WinLab/carrel/commit/56799d53cd02875f420ce6922d71a534558f983e))
* **backup:** name the backup host in the site file ([#1234](https://github.com/NYCU-WinLab/carrel/issues/1234)) ([67f1333](https://github.com/NYCU-WinLab/carrel/commit/67f13337b57899f7e2a9b228d9c654667e29d0a3))
* **netbox:** keep an echoed token out of NetBox error text ([#1241](https://github.com/NYCU-WinLab/carrel/issues/1241)) ([f13f78f](https://github.com/NYCU-WinLab/carrel/commit/f13f78f661c41c1424f1766861563229177fe29e))
* **sites:** check numeric strings only under the keys num reads ([#1221](https://github.com/NYCU-WinLab/carrel/issues/1221)) ([4642631](https://github.com/NYCU-WinLab/carrel/commit/4642631dcc85ba2edb45009bdb3623bf31844661))

## [0.26.0](https://github.com/NYCU-WinLab/carrel/compare/v0.25.0...v0.26.0) (2026-12-01)


### Features

* **agent:** relay a private site's guest reports to the control plane ([#1179](https://github.com/NYCU-WinLab/carrel/issues/1179)) ([144e484](https://github.com/NYCU-WinLab/carrel/commit/144e484ea1d5365cc056b2fab0c89156ed732146)), closes [#1099](https://github.com/NYCU-WinLab/carrel/issues/1099)
* **entry:** give a private site's machine an approved lab name ([#1209](https://github.com/NYCU-WinLab/carrel/issues/1209)) ([e7a8ee7](https://github.com/NYCU-WinLab/carrel/commit/e7a8ee7c0a364c6126f5e0ec7d030c40ac74bc50))
* **entry:** give a private site's machine an approved lab port ([#1208](https://github.com/NYCU-WinLab/carrel/issues/1208)) ([c895505](https://github.com/NYCU-WinLab/carrel/commit/c895505a2b9bf959049e43d4a8880cac4d93d404))
* **entry:** record a private machine's port on the owner's own address ([#1210](https://github.com/NYCU-WinLab/carrel/issues/1210)) ([2955228](https://github.com/NYCU-WinLab/carrel/commit/295522852b567b8a6100fedf020563374fe7751c))
* **install:** install a private site's agent from the release archive ([#1189](https://github.com/NYCU-WinLab/carrel/issues/1189)) ([aeed758](https://github.com/NYCU-WinLab/carrel/commit/aeed758fb41a8e07a85c4316c9e401ed0863473e)), closes [#1116](https://github.com/NYCU-WinLab/carrel/issues/1116)
* **install:** run the tenant resolver on a private site's nodes ([#1188](https://github.com/NYCU-WinLab/carrel/issues/1188)) ([000ec2b](https://github.com/NYCU-WinLab/carrel/commit/000ec2b168cb9107e6bcd6b7d08d3cccad7c7466)), closes [#1115](https://github.com/NYCU-WinLab/carrel/issues/1115)
* **jump:** reach a private site's machines through the jump host ([#1192](https://github.com/NYCU-WinLab/carrel/issues/1192)) ([2bed69d](https://github.com/NYCU-WinLab/carrel/commit/2bed69d904ccf2773b4043b8e8ea0398de6cd723))
* **network:** a private site's egress and SDN stay on its own nodes ([#1184](https://github.com/NYCU-WinLab/carrel/issues/1184)) ([21bc178](https://github.com/NYCU-WinLab/carrel/commit/21bc1785515987b27a74102d4f4c638bc72369fe)), closes [#1113](https://github.com/NYCU-WinLab/carrel/issues/1113) [#1114](https://github.com/NYCU-WinLab/carrel/issues/1114)
* **network:** apply the private-site star on the exit node ([#1181](https://github.com/NYCU-WinLab/carrel/issues/1181)) ([e0c5627](https://github.com/NYCU-WinLab/carrel/commit/e0c5627545027e831b57c8a263887d18fc8432a6)), closes [#1111](https://github.com/NYCU-WinLab/carrel/issues/1111)
* **network:** send private-site WireGuard peers to the exit node ([#1180](https://github.com/NYCU-WinLab/carrel/issues/1180)) ([5dc4f30](https://github.com/NYCU-WinLab/carrel/commit/5dc4f304ccdd49fd07fc9d7918e3169c9b37c73c)), closes [#1108](https://github.com/NYCU-WinLab/carrel/issues/1108)
* **network:** the private site's end of the tunnel to the lab ([#1183](https://github.com/NYCU-WinLab/carrel/issues/1183)) ([d5036dc](https://github.com/NYCU-WinLab/carrel/commit/d5036dcf186ae0a99716c7d49172de2db9bc51e4)), closes [#1182](https://github.com/NYCU-WinLab/carrel/issues/1182)
* **reconcile:** send a private site only its owner's rows ([#1166](https://github.com/NYCU-WinLab/carrel/issues/1166)) ([51201dd](https://github.com/NYCU-WinLab/carrel/commit/51201dd2ff0d759aad6891a373812f21089ea848)), closes [#1119](https://github.com/NYCU-WinLab/carrel/issues/1119) [#1120](https://github.com/NYCU-WinLab/carrel/issues/1120)
* **reconcile:** send each active private site its owner's state ([#1170](https://github.com/NYCU-WinLab/carrel/issues/1170)) ([882e945](https://github.com/NYCU-WinLab/carrel/commit/882e945943cf3c32bc0d666a3a9b7a41fd0a8e52)), closes [#1123](https://github.com/NYCU-WinLab/carrel/issues/1123)
* **sites:** find a private machine on its own node and site ([#1173](https://github.com/NYCU-WinLab/carrel/issues/1173)) ([658213c](https://github.com/NYCU-WinLab/carrel/commit/658213c50127f72fe46bce6c88fec37eaf8196fc))
* **sites:** give a private machine its site's address and no lab port ([#1174](https://github.com/NYCU-WinLab/carrel/issues/1174)) ([a11d05a](https://github.com/NYCU-WinLab/carrel/commit/a11d05a1bf9c50ccf8805bbd09d5b32b5033d715))
* **sites:** let a member place machines on their own private site ([#1175](https://github.com/NYCU-WinLab/carrel/issues/1175)) ([2da3552](https://github.com/NYCU-WinLab/carrel/commit/2da3552cccee9e6c404b926cac7b61b96a30d942)), closes [#1098](https://github.com/NYCU-WinLab/carrel/issues/1098)
* **sites:** readiness for private machines through the site's node ([#1178](https://github.com/NYCU-WinLab/carrel/issues/1178)) ([bc31b4e](https://github.com/NYCU-WinLab/carrel/commit/bc31b4ebdcc4f28587e7f258b583f81d7cbf9da7))
* **sites:** scale the memory reserve to a private site's host ([#1205](https://github.com/NYCU-WinLab/carrel/issues/1205)) ([94388c2](https://github.com/NYCU-WinLab/carrel/commit/94388c2be4dce3ec4710da725370acbdf54816b9))
* **sites:** site_revoke ends a member's private site ([#1194](https://github.com/NYCU-WinLab/carrel/issues/1194)) ([ead4c6b](https://github.com/NYCU-WinLab/carrel/commit/ead4c6bfdfbc35b65f996fe1fe3ae72e978a9ed2)), closes [#1103](https://github.com/NYCU-WinLab/carrel/issues/1103)
* **sites:** treat every private site report as untrusted ([#1177](https://github.com/NYCU-WinLab/carrel/issues/1177)) ([846bf7e](https://github.com/NYCU-WinLab/carrel/commit/846bf7eae0027ffb75edfa53b674804bde877659)), closes [#1097](https://github.com/NYCU-WinLab/carrel/issues/1097)


### Bug fixes

* **agent:** bound how long a private site's agent can hold a call ([#1169](https://github.com/NYCU-WinLab/carrel/issues/1169)) ([140a460](https://github.com/NYCU-WinLab/carrel/commit/140a460658544437833dff69fe9dfb8749f77715)), closes [#1096](https://github.com/NYCU-WinLab/carrel/issues/1096)
* **deploy:** fail the deploy when the node firewall is behind the release ([#1203](https://github.com/NYCU-WinLab/carrel/issues/1203)) ([2ef16ae](https://github.com/NYCU-WinLab/carrel/commit/2ef16aec39dcfd935c2e3b33baadb0c0679273a3))
* **entry:** bound own-address records and refuse the public pool ([#1217](https://github.com/NYCU-WinLab/carrel/issues/1217)) ([25138b6](https://github.com/NYCU-WinLab/carrel/commit/25138b6a632214a7a0bda2fdc90b66acc7b0b351))
* **entry:** release a name approval when its private machine is deleted ([#1219](https://github.com/NYCU-WinLab/carrel/issues/1219)) ([89a6a58](https://github.com/NYCU-WinLab/carrel/commit/89a6a58a474b3e6bbb5162e63967db7e6de058a3))
* **network:** open and reserve the private sites' tunnel port ([#1190](https://github.com/NYCU-WinLab/carrel/issues/1190)) ([5d97362](https://github.com/NYCU-WinLab/carrel/commit/5d97362c55596e8547844873bde4cbc1d8769a04))
* **network:** send the jump host's SSH replies to a private site through main ([#1216](https://github.com/NYCU-WinLab/carrel/issues/1216)) ([eb1afe5](https://github.com/NYCU-WinLab/carrel/commit/eb1afe5af09e4e84a9d28a1ddb99f5b048b8561a))
* **node:** a private node's whole reconcile and replay run ([#1193](https://github.com/NYCU-WinLab/carrel/issues/1193)) ([52bb3bb](https://github.com/NYCU-WinLab/carrel/commit/52bb3bb1371cc8f92a393a6335edfcde16ae341f))
* **node:** node-agent places machines in a private site's own range ([#1187](https://github.com/NYCU-WinLab/carrel/issues/1187)) ([709135c](https://github.com/NYCU-WinLab/carrel/commit/709135c9aa75b14ba2a7d55f5c3d3863a7535de9)), closes [#1185](https://github.com/NYCU-WinLab/carrel/issues/1185)
* **reconcile:** skip a private site whose agent is not polling ([#1171](https://github.com/NYCU-WinLab/carrel/issues/1171)) ([18806fb](https://github.com/NYCU-WinLab/carrel/commit/18806fba55abd906afed09ebaa0f00c7b1c63fb2))
* **sites:** cap cloud_init kept from a private site's reply ([#1218](https://github.com/NYCU-WinLab/carrel/issues/1218)) ([adbe610](https://github.com/NYCU-WinLab/carrel/commit/adbe610c815d588869a5c8261cc00f28f9c7dd76))
* **sites:** close the [#568](https://github.com/NYCU-WinLab/carrel/issues/568) step 4 review findings ([#1215](https://github.com/NYCU-WinLab/carrel/issues/1215)) ([96d8c51](https://github.com/NYCU-WinLab/carrel/commit/96d8c513961fa617073e860a868525a84b9c9f32))
* **sites:** keep a private site's pool clear of its owner's networks ([#1172](https://github.com/NYCU-WinLab/carrel/issues/1172)) ([c869b25](https://github.com/NYCU-WinLab/carrel/commit/c869b25f9c362d2ec7b78bda68de74732636d0f2))
* **sites:** keep a private site's tunnel and subnet through a new pairing ([#1206](https://github.com/NYCU-WinLab/carrel/issues/1206)) ([7d85c10](https://github.com/NYCU-WinLab/carrel/commit/7d85c106a19f4738fefdd84b6ff29ccd8921b618))
* **sites:** keep private nodes off lab-wide work, plugins and freeze ([#1167](https://github.com/NYCU-WinLab/carrel/issues/1167)) ([6865e5d](https://github.com/NYCU-WinLab/carrel/commit/6865e5d6b910d93dfbad67d454652f86393c7179))
* **sites:** let an owner remove a machine kept on a revoked site ([#1207](https://github.com/NYCU-WinLab/carrel/issues/1207)) ([ab0374c](https://github.com/NYCU-WinLab/carrel/commit/ab0374c9239f615a22434cf951169204e2edeebf))
* **sites:** let lab machines reach their owner's private sites ([#1197](https://github.com/NYCU-WinLab/carrel/issues/1197)) ([6cfaa7c](https://github.com/NYCU-WinLab/carrel/commit/6cfaa7cf99f89d66848f46b7bd9787436cf10d84))
* **sites:** make a private create work and keep its rows off the lab ([#1176](https://github.com/NYCU-WinLab/carrel/issues/1176)) ([5707e3f](https://github.com/NYCU-WinLab/carrel/commit/5707e3fd90747c038fb34addf3f0b7660e273fae))
* **sites:** name the private site in a failure on its machine ([#1204](https://github.com/NYCU-WinLab/carrel/issues/1204)) ([bc6d46e](https://github.com/NYCU-WinLab/carrel/commit/bc6d46ef6925eea8fe5c953dee01f0bc78d29640))
* **sites:** what a live private site needed on staging ([#1196](https://github.com/NYCU-WinLab/carrel/issues/1196)) ([03ceb4f](https://github.com/NYCU-WinLab/carrel/commit/03ceb4f071efeb611785a21776f084b940687d52))

## [0.25.0](https://github.com/NYCU-WinLab/carrel/compare/v0.24.0...v0.25.0) (2026-12-01)


### Features

* **agent:** carrel-agent -pair pairs a private site with a pinned CA ([#1158](https://github.com/NYCU-WinLab/carrel/issues/1158)) ([2fb7619](https://github.com/NYCU-WinLab/carrel/commit/2fb76195e004bdf8d4d4411a8cae1d6d5da6d8cb)), closes [#1149](https://github.com/NYCU-WinLab/carrel/issues/1149)
* **deploy:** turn on the pairing listener from the site file ([#1165](https://github.com/NYCU-WinLab/carrel/issues/1165)) ([7c9b0cc](https://github.com/NYCU-WinLab/carrel/commit/7c9b0cce9743bdd40a4a70c25734267787920cc0))
* **pairing:** the private site agent fetches its certificate and signs in ([#1156](https://github.com/NYCU-WinLab/carrel/issues/1156)) ([e880696](https://github.com/NYCU-WinLab/carrel/commit/e880696e8e5a0c5d9b221715b4571373ae5d2072))


### Bug fixes

* **pairing:** close the step 3 review findings ([#1161](https://github.com/NYCU-WinLab/carrel/issues/1161)) ([a64e327](https://github.com/NYCU-WinLab/carrel/commit/a64e32779f49d5b96df835e86299b18d5a25e7a2))

## [0.24.0](https://github.com/NYCU-WinLab/carrel/compare/v0.23.0...v0.24.0) (2026-11-30)


### Features

* **agent:** public pairing listener and redeem route ([#1148](https://github.com/NYCU-WinLab/carrel/issues/1148)) ([4c5cd2e](https://github.com/NYCU-WinLab/carrel/commit/4c5cd2e763cb87a04ea7fa00abc3ba495b1c75fb))
* **install:** add a private mode to the site file and skip CT 100 and CT 101 ([#1131](https://github.com/NYCU-WinLab/carrel/issues/1131)) ([57b0a79](https://github.com/NYCU-WinLab/carrel/commit/57b0a799b02119eb1aec62f7e61a660ba7f8998a))
* **network:** render nft rules for the private-site star ([#1129](https://github.com/NYCU-WinLab/carrel/issues/1129)) ([0a4055b](https://github.com/NYCU-WinLab/carrel/commit/0a4055be45fdb39a8d20c2c799ad1b0c50f221df))
* **network:** render WireGuard peers for private sites ([#1128](https://github.com/NYCU-WinLab/carrel/issues/1128)) ([d524956](https://github.com/NYCU-WinLab/carrel/commit/d52495628db0a69e227992232cc0c10e17ea36ff))
* **pairing:** admin approval issues the private site's id, octet and name ([#1154](https://github.com/NYCU-WinLab/carrel/issues/1154)) ([4783492](https://github.com/NYCU-WinLab/carrel/commit/47834925824adec1797e53beea1e05cf3cfefeab))
* **pairing:** mint a single-use pairing token (site_pair, site_pair_cancel) ([#1134](https://github.com/NYCU-WinLab/carrel/issues/1134)) ([5cf5e34](https://github.com/NYCU-WinLab/carrel/commit/5cf5e340d9eb5c80a026c013e6dc3622331495df))
* **pairing:** mint a single-use pairing token (site_pair, site_pair_cancel) ([#1135](https://github.com/NYCU-WinLab/carrel/issues/1135)) ([104544b](https://github.com/NYCU-WinLab/carrel/commit/104544b274e1d4384e1b17861f13f37bb6178693))
* **sites:** keep paired sites in the store beside config sites ([#1125](https://github.com/NYCU-WinLab/carrel/issues/1125)) ([d430e3d](https://github.com/NYCU-WinLab/carrel/commit/d430e3d923aa9af1c1da854c313615591be992fa))


### Bug fixes

* **agent:** route agent calls by the sites as they are now ([#1151](https://github.com/NYCU-WinLab/carrel/issues/1151)) ([3c16828](https://github.com/NYCU-WinLab/carrel/commit/3c168281a01cbbe8ee7ba6c8a4653865892eec29))
* **capabilities:** gate a tool by the target site's features ([#1106](https://github.com/NYCU-WinLab/carrel/issues/1106)) ([a796f29](https://github.com/NYCU-WinLab/carrel/commit/a796f29a391a6ba8d90a6c7027349f77f8eebca9))
* **sites:** keep private sites out of Sites ([#1127](https://github.com/NYCU-WinLab/carrel/issues/1127)) ([03ca116](https://github.com/NYCU-WinLab/carrel/commit/03ca116b1e46fe5b55bd8ddc858814b6c7e7579c))

## [0.23.0](https://github.com/NYCU-WinLab/carrel/compare/v0.22.0...v0.23.0) (2026-11-29)


### Features

* **carrel:** add a freeze capacity reservation record ([#971](https://github.com/NYCU-WinLab/carrel/issues/971)) ([4ff5127](https://github.com/NYCU-WinLab/carrel/commit/4ff5127ed1d5d49d9772111a785732fd5bf5792c))
* **config:** accept a sites list and name the site in every result ([#1060](https://github.com/NYCU-WinLab/carrel/issues/1060)) ([e7a4d47](https://github.com/NYCU-WinLab/carrel/commit/e7a4d4732f23e68bfd2d940491034e04f7b8e94c))
* **config:** fold a one-entry sites list at load and check sites ([#1067](https://github.com/NYCU-WinLab/carrel/issues/1067)) ([709d367](https://github.com/NYCU-WinLab/carrel/commit/709d36719af00b9f7fe1b6f8a2cb1678f7ed6d57))
* **freeze:** freeze to a backup storage that is no Proxmox Backup Server ([#1009](https://github.com/NYCU-WinLab/carrel/issues/1009)) ([9eaae5c](https://github.com/NYCU-WinLab/carrel/commit/9eaae5c94a067b0406e1863993d6926ec87f6f8d))
* **freeze:** restore thawed machines into the pool ([#997](https://github.com/NYCU-WinLab/carrel/issues/997)) ([f7b2c15](https://github.com/NYCU-WinLab/carrel/commit/f7b2c15addfb8abebb6c2d5af9d1b54ff355af76))
* keep guests on an LVM thin pool as well as on ZFS ([#1024](https://github.com/NYCU-WinLab/carrel/issues/1024)) ([dba300f](https://github.com/NYCU-WinLab/carrel/commit/dba300fe346896b5b186907ef08dccfac42622fc))
* keep storage samples per tenant and site ([#1066](https://github.com/NYCU-WinLab/carrel/issues/1066)) ([711af7e](https://github.com/NYCU-WinLab/carrel/commit/711af7e5ab9da890c7f263388f51a32773e58075))
* **ledger:** record the site on plugin objects and storage samples ([#1061](https://github.com/NYCU-WinLab/carrel/issues/1061)) ([80efa37](https://github.com/NYCU-WinLab/carrel/commit/80efa37212f1b74a32ad96009dd13473f38eff94))
* let a site run the tenant resolver with no HTTPS gateway ([#1003](https://github.com/NYCU-WinLab/carrel/issues/1003)) ([7e06a3b](https://github.com/NYCU-WinLab/carrel/commit/7e06a3bc6bf3528986791249865728ef9bf558a7))
* make placement, admission and capacity take a site ([#1062](https://github.com/NYCU-WinLab/carrel/issues/1062)) ([bb8723e](https://github.com/NYCU-WinLab/carrel/commit/bb8723e314f511f0d226edc573954824dfd13473))
* **node-agent:** add PVE tenant pool helpers ([#987](https://github.com/NYCU-WinLab/carrel/issues/987)) ([3c0d731](https://github.com/NYCU-WinLab/carrel/commit/3c0d73174f9f77fe3b228e9f59b75c3f1beee108))
* **node-agent:** create tenant machines inside the pool ([#998](https://github.com/NYCU-WinLab/carrel/issues/998)) ([d352bd9](https://github.com/NYCU-WinLab/carrel/commit/d352bd9d48606c22a9417c3820f2d579311a85d0))
* **node-agent:** move existing tenant machines into the pool ([#996](https://github.com/NYCU-WinLab/carrel/issues/996)) ([2867203](https://github.com/NYCU-WinLab/carrel/commit/28672039e11b2d593e9f1ea8f7bf46ab0ed411d8))
* **placement:** place, admit and migrate within one site ([#1064](https://github.com/NYCU-WinLab/carrel/issues/1064)) ([67504b8](https://github.com/NYCU-WinLab/carrel/commit/67504b8fbb812b97b03c85fbaa307584ddf4ca3c))
* **plugins:** show the plugin registry per site ([#1065](https://github.com/NYCU-WinLab/carrel/issues/1065)) ([9c677d4](https://github.com/NYCU-WinLab/carrel/commit/9c677d4a517c458703842195ca86eeda3b25bbcb))
* **quota:** accept a site in quota_set and quota_request ([#1086](https://github.com/NYCU-WinLab/carrel/issues/1086)) ([b3307b4](https://github.com/NYCU-WinLab/carrel/commit/b3307b43ea82127a8fdf601caaf1d8015cffb8e7))
* **quota:** count quota usage and admission per site ([#1079](https://github.com/NYCU-WinLab/carrel/issues/1079)) ([f0a668d](https://github.com/NYCU-WinLab/carrel/commit/f0a668dd55935f3cd2e70feade14b093c1ac1ec5))
* **quota:** report quota usage per site in quota_get ([#1085](https://github.com/NYCU-WinLab/carrel/issues/1085)) ([b0acc53](https://github.com/NYCU-WinLab/carrel/commit/b0acc53d24f2268c8ac8090ea1f72b4cc47e61b2))
* **quota:** store per-site quota overrides and read site limits ([#1071](https://github.com/NYCU-WinLab/carrel/issues/1071)) ([3b6afe7](https://github.com/NYCU-WinLab/carrel/commit/3b6afe7873322a791fa7905099eef046e0167fc8))
* record the site on migrated snapshot records ([#1070](https://github.com/NYCU-WinLab/carrel/issues/1070)) ([2ad1b7a](https://github.com/NYCU-WinLab/carrel/commit/2ad1b7a693d76c5f4c73a13a63ae7540c3d50bd5))
* run the control plane without a DNS provider ([#995](https://github.com/NYCU-WinLab/carrel/issues/995)) ([9971a27](https://github.com/NYCU-WinLab/carrel/commit/9971a274d6182fe512605b8b5ef4c0af4de1c23d))
* **sites:** name the site in every error result ([#1063](https://github.com/NYCU-WinLab/carrel/issues/1063)) ([06d472d](https://github.com/NYCU-WinLab/carrel/commit/06d472d8240d7bda9c1439632c7f3e1be516785c))


### Bug fixes

* **carrel:** deleting a frozen machine whose thaw restored it points to machine_delete ([#969](https://github.com/NYCU-WinLab/carrel/issues/969)) ([ca17173](https://github.com/NYCU-WinLab/carrel/commit/ca17173b6182e907fcb805d69e8deefb0aca14e7))
* **carrel:** release a leftover freeze reservation when FinishFreeze resumes or finds the record committed ([#989](https://github.com/NYCU-WinLab/carrel/issues/989)) ([a40f4e9](https://github.com/NYCU-WinLab/carrel/commit/a40f4e9209d001e5ec243d5aa884fc26e733160d))
* **carrel:** reserve frozen capacity in FreezeMachine under the writer lock ([#981](https://github.com/NYCU-WinLab/carrel/issues/981)) ([1458a35](https://github.com/NYCU-WinLab/carrel/commit/1458a35ae1e3d93405bf26f86f7999a9a7f56e56))
* **carrel:** reserve the thaw quota across retries of a thaw ([#976](https://github.com/NYCU-WinLab/carrel/issues/976)) ([6bfa8ea](https://github.com/NYCU-WinLab/carrel/commit/6bfa8eaaea37ccd45bcc711f2345027aa739f73e))
* close the rough edges of a site with no DNS provider ([#1004](https://github.com/NYCU-WinLab/carrel/issues/1004)) ([4d89716](https://github.com/NYCU-WinLab/carrel/commit/4d89716c2bdb243dca5f6d2b1ccc294dc20a47ad))
* close the thaw placement test that a merge left unfinished ([#1020](https://github.com/NYCU-WinLab/carrel/issues/1020)) ([78400ca](https://github.com/NYCU-WinLab/carrel/commit/78400ca7f5b6a236cd95f29c13621a2ff653c2d1))
* **config:** refuse a site with no nodes ([#1080](https://github.com/NYCU-WinLab/carrel/issues/1080)) ([9b3cfe5](https://github.com/NYCU-WinLab/carrel/commit/9b3cfe56882a7eeecb0526ba33a3ff231c96d957))
* count thin snapshot LVs that Carrel did not record ([#1029](https://github.com/NYCU-WinLab/carrel/issues/1029)) ([0f23fe5](https://github.com/NYCU-WinLab/carrel/commit/0f23fe5f4d78cf97de8956914495a499a8a17916))
* **freeze:** accept storage IDs with an upper-case first letter ([#1019](https://github.com/NYCU-WinLab/carrel/issues/1019)) ([9e1feef](https://github.com/NYCU-WinLab/carrel/commit/9e1feef6e6fa38614b1f882f42d2fa3a1271e95e))
* **freeze:** follow a backup's removal task and count a failed one as kept ([#1010](https://github.com/NYCU-WinLab/carrel/issues/1010)) ([0069776](https://github.com/NYCU-WinLab/carrel/commit/0069776a9ac4c15ed1194d5496ea8d9d10c39a52))
* **freeze:** keep sweeping the other sites when one site's backup sweep fails ([#1083](https://github.com/NYCU-WinLab/carrel/issues/1083)) ([d860042](https://github.com/NYCU-WinLab/carrel/commit/d860042a9da8e4dea3215e838472c33a7f071c43))
* **freeze:** place a thaw start the plugin refuses on another node ([#1018](https://github.com/NYCU-WinLab/carrel/issues/1018)) ([686f2e4](https://github.com/NYCU-WinLab/carrel/commit/686f2e4c684f442f5a0d6169c5bcca9b9c1a3393))
* **freeze:** refuse a row whose node is no longer configured ([#1082](https://github.com/NYCU-WinLab/carrel/issues/1082)) ([43cb96d](https://github.com/NYCU-WinLab/carrel/commit/43cb96d1d6a994f40dd6050ef8e5fdbe95cb1cea))
* **gateway:** serve the other names when one certificate has expired ([#1002](https://github.com/NYCU-WinLab/carrel/issues/1002)) ([67d3dc2](https://github.com/NYCU-WinLab/carrel/commit/67d3dc279196019ad1e5149ea34615e7d3852617))
* guard configure-freeze-plugin.py against concurrent runs ([#972](https://github.com/NYCU-WinLab/carrel/issues/972)) ([92668f2](https://github.com/NYCU-WinLab/carrel/commit/92668f2b445591be1a1c0b2643a87d0795f9b6df))
* **import:** place machine_import on the site of the target node ([#1081](https://github.com/NYCU-WinLab/carrel/issues/1081)) ([4b4fe51](https://github.com/NYCU-WinLab/carrel/commit/4b4fe5100b074529752963d808488ec69be676c2))
* keep the run key when a freeze result names no backup ([#979](https://github.com/NYCU-WinLab/carrel/issues/979)) ([a99182f](https://github.com/NYCU-WinLab/carrel/commit/a99182f794da467d1f2c3f0376434c43a73f21eb))
* leave nothing stale when a site converts between gateway and no gateway ([#1007](https://github.com/NYCU-WinLab/carrel/issues/1007)) ([be55c1b](https://github.com/NYCU-WinLab/carrel/commit/be55c1b28f4e0b9ea7166c6dc1c2679318a94330))
* name the configured site in DNS owner tags ([#1021](https://github.com/NYCU-WinLab/carrel/issues/1021)) ([261b208](https://github.com/NYCU-WinLab/carrel/commit/261b2080c66576b13e4d8cbfa1ec4b9247aec87d))
* place a thaw only on a node that reports the freeze plugin ([#977](https://github.com/NYCU-WinLab/carrel/issues/977)) ([a74cf73](https://github.com/NYCU-WinLab/carrel/commit/a74cf73ecb9877107df5771e9ae196a56518c4f4)), closes [#952](https://github.com/NYCU-WinLab/carrel/issues/952)
* take the machine_import target storage from the node ([#1032](https://github.com/NYCU-WinLab/carrel/issues/1032)) ([040b7d0](https://github.com/NYCU-WinLab/carrel/commit/040b7d0db5e25b2a9e135ce64a4c02fd4d02c89b)), closes [#1023](https://github.com/NYCU-WinLab/carrel/issues/1023)
* tell an unreadable thin metadata reading from a full pool ([#1030](https://github.com/NYCU-WinLab/carrel/issues/1030)) ([bedf796](https://github.com/NYCU-WinLab/carrel/commit/bedf7966585dab884ca790f1bb4fdaeedb0723a8))
* treat a foreign wildcard record over an exact grant as existing ([#1025](https://github.com/NYCU-WinLab/carrel/issues/1025)) ([250caba](https://github.com/NYCU-WinLab/carrel/commit/250caba2f062d102ed2e42c24dbca5c81a736f55))

## [0.22.0](https://github.com/NYCU-WinLab/carrel/compare/v0.21.0...v0.22.0) (2026-11-29)


### Features

* add the freeze plugin token setup script ([#944](https://github.com/NYCU-WinLab/carrel/issues/944)) ([c3f42a0](https://github.com/NYCU-WinLab/carrel/commit/c3f42a0beb7888400d80ea183ca1da1b66e0242f))
* add the tag plugin, written from the plugin guide ([#942](https://github.com/NYCU-WinLab/carrel/issues/942)) ([e67d542](https://github.com/NYCU-WinLab/carrel/commit/e67d5422d127576cfbd68ac869ac6067cbbf32a7))
* **carrel:** drop an object record when a failed create or delete reports made_nothing ([#962](https://github.com/NYCU-WinLab/carrel/issues/962)) ([d39498a](https://github.com/NYCU-WinLab/carrel/commit/d39498addb24cfe58b1fd2159a66b790d963ab9c))
* run freeze and thaw in the freeze plugin ([#941](https://github.com/NYCU-WinLab/carrel/issues/941)) ([f1ad6ad](https://github.com/NYCU-WinLab/carrel/commit/f1ad6addc1114ff58b670bd99fff1bf4843c9929))

## [0.21.0](https://github.com/NYCU-WinLab/carrel/compare/v0.20.1...v0.21.0) (2026-11-29)


### Features

* add the release drill and its smoke check for staging ([#938](https://github.com/NYCU-WinLab/carrel/issues/938)) ([9c3f625](https://github.com/NYCU-WinLab/carrel/commit/9c3f6259e8e493b499ecd7bcaddb89499c6ee48b)), closes [#769](https://github.com/NYCU-WinLab/carrel/issues/769)

## [0.20.1](https://github.com/NYCU-WinLab/carrel/compare/v0.20.0...v0.20.1) (2026-11-29)


### Bug fixes

* retire a node key a failed deploy made ([#936](https://github.com/NYCU-WinLab/carrel/issues/936)) ([9ba6934](https://github.com/NYCU-WinLab/carrel/commit/9ba6934df7ff6a96958d733afa13364e3ecefe1a))

## [0.20.0](https://github.com/NYCU-WinLab/carrel/compare/v0.19.0...v0.20.0) (2026-11-29)


### Features

* machine_get lists owner checks for an imported machine ([#925](https://github.com/NYCU-WinLab/carrel/issues/925)) ([6c0bb57](https://github.com/NYCU-WinLab/carrel/commit/6c0bb579e0066550fdcc7c31b69322b91f16be05))
* normalize the network of an imported guest ([#929](https://github.com/NYCU-WinLab/carrel/issues/929)) ([8dfb058](https://github.com/NYCU-WinLab/carrel/commit/8dfb0581420b5d1df0627f736a6c8416ff8ca03e))
* remove foreign keys and set CPU type on an imported guest ([#930](https://github.com/NYCU-WinLab/carrel/issues/930)) ([e298cc5](https://github.com/NYCU-WinLab/carrel/commit/e298cc56c39c32b57ff9c121f39b57f7b88b97c8))
* remove the control plane's node key once every node uses the agent ([#933](https://github.com/NYCU-WinLab/carrel/issues/933)) ([f9f8a72](https://github.com/NYCU-WinLab/carrel/commit/f9f8a722a1b1cf9c089f6dd6121279145fad4aa5))
* verify an imported guest and set needs_owner_fix on failure ([#931](https://github.com/NYCU-WinLab/carrel/issues/931)) ([d03abb6](https://github.com/NYCU-WinLab/carrel/commit/d03abb67742c956d5f8fd7ac209a954b31d0af7e))


### Bug fixes

* machine_import retry resumes the job and shows the Proxmox error ([#927](https://github.com/NYCU-WinLab/carrel/issues/927)) ([7ffe888](https://github.com/NYCU-WinLab/carrel/commit/7ffe8883f57411a4f13bb625bd7d27ec1b480af1))
* recompute renamed idempotency fingerprints after the service rename ([#923](https://github.com/NYCU-WinLab/carrel/issues/923)) ([1ac560f](https://github.com/NYCU-WinLab/carrel/commit/1ac560faf6c6d33007af82f0d1902da28172fb38))
* tag imported guests so node actions accept them ([#924](https://github.com/NYCU-WinLab/carrel/issues/924)) ([ee419b0](https://github.com/NYCU-WinLab/carrel/commit/ee419b06c811c96980f0230e8db80f25b770393e))

## [0.19.0](https://github.com/NYCU-WinLab/carrel/compare/v0.18.0...v0.19.0) (2026-11-28)


### ⚠ BREAKING CHANGES

* function_* tools are service_*, domain_add takes service, quota keys are services and service_gb, agent paths are /services/v1/*, config keys are service_hosts, service_env_key and service_env_old_keys, and the host daemon is carrel-svcd.

### Features

* a plugin object record can stand for a frozen machine ([#727](https://github.com/NYCU-WinLab/carrel/issues/727)) ([4efb4a0](https://github.com/NYCU-WinLab/carrel/commit/4efb4a02c576f0a76c07725166dbc13ca18eac94))
* add an ordered gateway sender with bounded retry ([#812](https://github.com/NYCU-WinLab/carrel/issues/812)) ([9b83441](https://github.com/NYCU-WinLab/carrel/commit/9b83441e1fa3695368bbb30fbb96dfba638e7225))
* add machine_import dry_run plan ([#901](https://github.com/NYCU-WinLab/carrel/issues/901)) ([0e0005f](https://github.com/NYCU-WinLab/carrel/commit/0e0005ffedad6092d7d17f1a2a4b5864438ec0a8))
* add source_add to register a Proxmox host ([#900](https://github.com/NYCU-WinLab/carrel/issues/900)) ([61ddfe6](https://github.com/NYCU-WinLab/carrel/commit/61ddfe6ac4a1958210cd91a64517160cb057dcf7))
* app_logs reads a running app's journal ([#640](https://github.com/NYCU-WinLab/carrel/issues/640)) ([#750](https://github.com/NYCU-WinLab/carrel/issues/750)) ([4f230fb](https://github.com/NYCU-WinLab/carrel/commit/4f230fb323ceff15a14d7aa4ddd63d7281062557))
* **auth:** look up a member's Keycloak enabled flag and groups ([#870](https://github.com/NYCU-WinLab/carrel/issues/870)) ([c5b28fa](https://github.com/NYCU-WinLab/carrel/commit/c5b28fa837fbf4eb13199b380e625a28f64e3746))
* configure the OIDC provider for self-hosting ([#654](https://github.com/NYCU-WinLab/carrel/issues/654)) ([#747](https://github.com/NYCU-WinLab/carrel/issues/747)) ([b51f289](https://github.com/NYCU-WinLab/carrel/commit/b51f289237f63842acfb57e1abe2026e9da75267))
* deploy each pull request to its own preview function ([#645](https://github.com/NYCU-WinLab/carrel/issues/645)) ([#765](https://github.com/NYCU-WinLab/carrel/issues/765)) ([a5894c8](https://github.com/NYCU-WinLab/carrel/commit/a5894c8e67fd7a4622147c6abe64c15939ca74c4))
* **evals:** offline bench harness with two arms and masked transcripts, plus rescue cases ([#876](https://github.com/NYCU-WinLab/carrel/issues/876)) ([fa0ccfd](https://github.com/NYCU-WinLab/carrel/commit/fa0ccfd4638f3b1989779aba8901a9303a9031fa))
* every tool gets an HTTP route ([#756](https://github.com/NYCU-WinLab/carrel/issues/756)) ([923b107](https://github.com/NYCU-WinLab/carrel/commit/923b10730158d3084261b40e115dabc81ce1356a))
* **freeze:** freeze plugin skeleton with Describe and Probe ([#733](https://github.com/NYCU-WinLab/carrel/issues/733)) ([767db9a](https://github.com/NYCU-WinLab/carrel/commit/767db9a488326ef333021a0250307c4e600b9d85))
* install a node with one command, install.sh ([#569](https://github.com/NYCU-WinLab/carrel/issues/569)) ([#792](https://github.com/NYCU-WinLab/carrel/issues/792)) ([3cb51ee](https://github.com/NYCU-WinLab/carrel/commit/3cb51ee58065f64c5de58fb7243b8f6f3ee6d2c4))
* machine_import confirm moves the guest by remote-migrate ([#902](https://github.com/NYCU-WinLab/carrel/issues/902)) ([4e950ef](https://github.com/NYCU-WinLab/carrel/commit/4e950ef1fd5430cf5e4e64e3cf362e12316091a2))
* machine_reset_access recovers a VM whose keys were deleted ([#822](https://github.com/NYCU-WinLab/carrel/issues/822)) ([8a6bfe5](https://github.com/NYCU-WinLab/carrel/commit/8a6bfe57cb633a467ab9e3414b1a4d525ba37f83))
* **mcp:** serve skills_list and skill_get and point the server instructions at them ([#871](https://github.com/NYCU-WinLab/carrel/issues/871)) ([83647a2](https://github.com/NYCU-WinLab/carrel/commit/83647a2c4b3fe7ff1b6236873d58c3197c376a5c))
* **plugins:** ask the plugin to cancel an operation that hit its limit ([#731](https://github.com/NYCU-WinLab/carrel/issues/731)) ([6cf8b8c](https://github.com/NYCU-WinLab/carrel/commit/6cf8b8c9173cc1afc96506fc732bd7468ec0dfa5))
* **plugins:** fail a plugin operation that runs past its limit ([#729](https://github.com/NYCU-WinLab/carrel/issues/729)) ([17d7644](https://github.com/NYCU-WinLab/carrel/commit/17d764429a3836d29286f32a7469c6dfc756350d))
* read the installer's site values from the site file ([#569](https://github.com/NYCU-WinLab/carrel/issues/569)) ([#791](https://github.com/NYCU-WinLab/carrel/issues/791)) ([ac18a39](https://github.com/NYCU-WinLab/carrel/commit/ac18a39a603ec44df192fe31fb9cc56e7c2ca731))
* record and clear the grace start from a Keycloak check in the maintenance pass ([#875](https://github.com/NYCU-WinLab/carrel/issues/875)) ([296cb52](https://github.com/NYCU-WinLab/carrel/commit/296cb52792730f944b1c1df71958030b71bf7f64))
* roll back the newest control plane upgrade, database included ([#768](https://github.com/NYCU-WinLab/carrel/issues/768)) ([#772](https://github.com/NYCU-WinLab/carrel/issues/772)) ([7030d5b](https://github.com/NYCU-WinLab/carrel/commit/7030d5ba56f0357facc0c2a2efaa5ce280d96bf4))
* roll back the other nodes and the agents with the control plane ([#774](https://github.com/NYCU-WinLab/carrel/issues/774)) ([111beb8](https://github.com/NYCU-WinLab/carrel/commit/111beb87d7d2cc81207f275850561173d3cf151d))
* run a function on a cron schedule ([#643](https://github.com/NYCU-WinLab/carrel/issues/643)) ([#755](https://github.com/NYCU-WinLab/carrel/issues/755)) ([cfa6cbe](https://github.com/NYCU-WinLab/carrel/commit/cfa6cbe2bb2618707acc3223d33407cdb728a9a3))
* seal environment sets to each app's own key ([#639](https://github.com/NYCU-WinLab/carrel/issues/639)) ([#782](https://github.com/NYCU-WinLab/carrel/issues/782)) ([569d29c](https://github.com/NYCU-WinLab/carrel/commit/569d29cb5204f51272e4b33eac7b47269e8798f2))
* seal function environments to the function host's own key ([#639](https://github.com/NYCU-WinLab/carrel/issues/639)) ([#783](https://github.com/NYCU-WinLab/carrel/issues/783)) ([922bc45](https://github.com/NYCU-WinLab/carrel/commit/922bc45b029ed1c7c43d4dc8ee919bc6b0a75d31))
* seal function registry credentials to the function host's own key ([#639](https://github.com/NYCU-WinLab/carrel/issues/639)) ([#789](https://github.com/NYCU-WinLab/carrel/issues/789)) ([4f5ea2d](https://github.com/NYCU-WinLab/carrel/commit/4f5ea2d6648ef469398e264b24f3b0b682a7c821))
* send machine operation and quota warning events ([#642](https://github.com/NYCU-WinLab/carrel/issues/642)) ([#790](https://github.com/NYCU-WinLab/carrel/issues/790)) ([b329dca](https://github.com/NYCU-WinLab/carrel/commit/b329dcabe9b9de1e7bb44a633260787827f56aea))
* **site:** accept an optional underlay MAC per node in the site file ([#887](https://github.com/NYCU-WinLab/carrel/issues/887)) ([cb6e3fd](https://github.com/NYCU-WinLab/carrel/commit/cb6e3fd0110f3709b84ec0639e2737fc57c9358f))
* **skills:** add the skills package, frontmatter parser and the rescue skill ([#860](https://github.com/NYCU-WinLab/carrel/issues/860)) ([d59cec1](https://github.com/NYCU-WinLab/carrel/commit/d59cec127f2ac05dd88b5c78838014ba7e13d83d))
* **store:** add a grace start column to tenants and show it in tenant_list ([#869](https://github.com/NYCU-WinLab/carrel/issues/869)) ([95dc038](https://github.com/NYCU-WinLab/carrel/commit/95dc038743963a77f437a73e474fbcbba8c51577))
* take the site's DNS zone and public name from config.json ([#569](https://github.com/NYCU-WinLab/carrel/issues/569)) ([#793](https://github.com/NYCU-WinLab/carrel/issues/793)) ([396f9a0](https://github.com/NYCU-WinLab/carrel/commit/396f9a0cbd96fc435c6f720dd09b6066cc3b7f21))
* **telemetry:** span per skill_get and per skill and version in usage_report ([#877](https://github.com/NYCU-WinLab/carrel/issues/877)) ([b2c1bfc](https://github.com/NYCU-WinLab/carrel/commit/b2c1bfc13c9f3e578a4bb88c3d0612338991e565))
* tell members about deploys with webhooks and an event stream ([#642](https://github.com/NYCU-WinLab/carrel/issues/642)) ([#761](https://github.com/NYCU-WinLab/carrel/issues/761)) ([7bfce5a](https://github.com/NYCU-WinLab/carrel/commit/7bfce5afbd1dfb01abcabe47dffca01b7cf5dfbf))
* the database keeps a schema version and applies ordered migrations ([#741](https://github.com/NYCU-WinLab/carrel/issues/741)) ([9ad5dc3](https://github.com/NYCU-WinLab/carrel/commit/9ad5dc30c15b22b7f645f28dcd2ba09453a54098))
* warn the alerts when machine_reset_access changes a machine's keys ([#835](https://github.com/NYCU-WinLab/carrel/issues/835)) ([3fddfc9](https://github.com/NYCU-WinLab/carrel/commit/3fddfc9fe81b8198277dec4d85bad259f0e7f48a))


### Bug fixes

* a snapshot name collision keeps the plugin record ([#734](https://github.com/NYCU-WinLab/carrel/issues/734)) ([257cdce](https://github.com/NYCU-WinLab/carrel/commit/257cdcee0a44a77c2b0d28b33b85fb17f654c761))
* accept the site public address as a tenant entry in any range ([#814](https://github.com/NYCU-WinLab/carrel/issues/814)) ([3fa9283](https://github.com/NYCU-WinLab/carrel/commit/3fa928313ded3c276299375ab274d2fc25a3be28))
* bound the wait for the schema lock ([#749](https://github.com/NYCU-WinLab/carrel/issues/749)) ([78bef2d](https://github.com/NYCU-WinLab/carrel/commit/78bef2da1d5f1281beadbc70d9a163f1f182ef55))
* close a merged pull request preview only when the base branch matches ([#784](https://github.com/NYCU-WinLab/carrel/issues/784)) ([4896bc4](https://github.com/NYCU-WinLab/carrel/commit/4896bc4383185c995447b259efa6c0b2fe88c053))
* cloud-init reset keeps an allowlist of top-level keys ([#830](https://github.com/NYCU-WinLab/carrel/issues/830)) ([8655572](https://github.com/NYCU-WinLab/carrel/commit/8655572517da52c43d21893cb5ca5e2e7d8e2e35))
* confirm the gateway still holds a certificate before a record moves ([#808](https://github.com/NYCU-WinLab/carrel/issues/808)) ([d979840](https://github.com/NYCU-WinLab/carrel/commit/d9798404375175512a3fc852599e8b883f7efb13))
* finish the OIDC sign-in path for non-Keycloak providers ([#752](https://github.com/NYCU-WinLab/carrel/issues/752)) ([0389547](https://github.com/NYCU-WinLab/carrel/commit/038954788298197b45670cec9d04c327a7c85726))
* flag nodes with pve-cluster, pvestatd, pve-firewall or corosync down in node_list ([#881](https://github.com/NYCU-WinLab/carrel/issues/881)) ([4c631b1](https://github.com/NYCU-WinLab/carrel/commit/4c631b1b351454756801270818fb248b25f9c123))
* harden webhooks and the event stream after the [#761](https://github.com/NYCU-WinLab/carrel/issues/761) review ([#773](https://github.com/NYCU-WinLab/carrel/issues/773)) ([338b935](https://github.com/NYCU-WinLab/carrel/commit/338b9351fb0d225528cb56299114081d515e4e26)), closes [#762](https://github.com/NYCU-WinLab/carrel/issues/762)
* hide admin operations from tenant members in operation_get ([#763](https://github.com/NYCU-WinLab/carrel/issues/763)) ([a92de2e](https://github.com/NYCU-WinLab/carrel/commit/a92de2e132edc75aca4a2e1f33f675cf9137b664))
* install a site on a blank Proxmox host, proven on staging ([#569](https://github.com/NYCU-WinLab/carrel/issues/569)) ([#796](https://github.com/NYCU-WinLab/carrel/issues/796)) ([4fc4a18](https://github.com/NYCU-WinLab/carrel/commit/4fc4a18275a77634906bd97a74d9c3c85a627e0e))
* keep template preparation scratch off a shared /tmp ([#569](https://github.com/NYCU-WinLab/carrel/issues/569)) ([#797](https://github.com/NYCU-WinLab/carrel/issues/797)) ([1d84fed](https://github.com/NYCU-WinLab/carrel/commit/1d84fed8c1574e8a57952ac90d3953ef2ef9acb8))
* keep the oldest pre-upgrade schema copy per version ([#751](https://github.com/NYCU-WinLab/carrel/issues/751)) ([3a779cc](https://github.com/NYCU-WinLab/carrel/commit/3a779cc993faa6d05cae6c179994e2525afbb196))
* keep the WAL until the rollback rename succeeds and name a pruned archive ([#781](https://github.com/NYCU-WinLab/carrel/issues/781)) ([8e9c6a9](https://github.com/NYCU-WinLab/carrel/commit/8e9c6a9c9403c2df6998ee40bf47f612ab35705c))
* kick only domain maintenance and retry a preview domain when its certificate is late ([#786](https://github.com/NYCU-WinLab/carrel/issues/786)) ([468b4d4](https://github.com/NYCU-WinLab/carrel/commit/468b4d4dfa102e33a1eca55281fc9dbb4dfbfedd))
* let a move take a machine that is installing from an ISO ([#874](https://github.com/NYCU-WinLab/carrel/issues/874)) ([188205f](https://github.com/NYCU-WinLab/carrel/commit/188205f06cca7fc7dee5a788ae831bdf7b245341))
* let local storage hold imports on a site with the fetch container ([#840](https://github.com/NYCU-WinLab/carrel/issues/840)) ([e0b4159](https://github.com/NYCU-WinLab/carrel/commit/e0b4159192d1796ff3ef768eae3bdefa051a8434))
* name the site's origin in generated deploy workflows ([#859](https://github.com/NYCU-WinLab/carrel/issues/859)) ([aed0bfc](https://github.com/NYCU-WinLab/carrel/commit/aed0bfc2dff479de98870d801640d9d3debb6de4)), closes [#569](https://github.com/NYCU-WinLab/carrel/issues/569)
* **network:** match peer MAC on VXLAN and BGP accept rules when known ([#888](https://github.com/NYCU-WinLab/carrel/issues/888)) ([bbb7b94](https://github.com/NYCU-WinLab/carrel/commit/bbb7b94c29f1e6ad7c840ce8b525dcfb7dc6c099))
* **node-agent:** check both cloud-init files before rewriting the user file on reset ([#836](https://github.com/NYCU-WinLab/carrel/issues/836)) ([53ca920](https://github.com/NYCU-WinLab/carrel/commit/53ca920f75a890dbd5084d266b21c89fac485215))
* open the console after login with a same-site page, not a redirect ([#844](https://github.com/NYCU-WinLab/carrel/issues/844)) ([4e11df5](https://github.com/NYCU-WinLab/carrel/commit/4e11df5a46f71a4aa7b2f6cb36988311bc52f77d))
* **plugins:** let admin-only plugin operations act in any tenant ([#726](https://github.com/NYCU-WinLab/carrel/issues/726)) ([2d8e07b](https://github.com/NYCU-WinLab/carrel/commit/2d8e07bc3c5a30d2c42d737cc96c199c376dffbc))
* record a migration that failed only in cleanup after cutover ([#880](https://github.com/NYCU-WinLab/carrel/issues/880)) ([89bc09a](https://github.com/NYCU-WinLab/carrel/commit/89bc09ac784c105ede832de68a068e647c9251e8))
* record the reconcile revision before sending it ([#811](https://github.com/NYCU-WinLab/carrel/issues/811)) ([aca4d96](https://github.com/NYCU-WinLab/carrel/commit/aca4d96524ec511c8dd9dfa9bd8bfc156ecc94d8))
* refuse a private or tenant-range site public address ([#817](https://github.com/NYCU-WinLab/carrel/issues/817)) ([f28faf5](https://github.com/NYCU-WinLab/carrel/commit/f28faf5f6e09971f9486db60171dc093b6fd2904))
* refuse a retry of failed legacy snapshot operations clearly ([#728](https://github.com/NYCU-WinLab/carrel/issues/728)) ([0647dc9](https://github.com/NYCU-WinLab/carrel/commit/0647dc9247191ad053369eab3a6198c7b5417db0))
* refuse an origin outside the site domain in Config.Validate ([#795](https://github.com/NYCU-WinLab/carrel/issues/795)) ([bdad624](https://github.com/NYCU-WinLab/carrel/commit/bdad624803b4384049cd6fd9902a9626ab3e350e))
* refuse imports on local storage at a site with several nodes ([#873](https://github.com/NYCU-WinLab/carrel/issues/873)) ([03f91da](https://github.com/NYCU-WinLab/carrel/commit/03f91da3cd5fae15403efe153c593a2afbafe45a)), closes [#569](https://github.com/NYCU-WinLab/carrel/issues/569)
* replace caddy binary by rename so reruns do not hit Text file busy ([#810](https://github.com/NYCU-WinLab/carrel/issues/810)) ([ff16e32](https://github.com/NYCU-WinLab/carrel/commit/ff16e32a7af61bdd6fde86fb9d7e9bbbb4744a45))
* resume the saved reset record in machine_reset_access before validating keys ([#837](https://github.com/NYCU-WinLab/carrel/issues/837)) ([e90064a](https://github.com/NYCU-WinLab/carrel/commit/e90064afc4cfd461349a7efb44725ebf7376b446))
* send a new site's gateway its origin pair before any tenant exists ([#798](https://github.com/NYCU-WinLab/carrel/issues/798)) ([1f4b280](https://github.com/NYCU-WinLab/carrel/commit/1f4b280f8a250a9ebb14190b250124c918f7ab4e))
* send gateway config outside the writer lock in Reconcile ([#818](https://github.com/NYCU-WinLab/carrel/issues/818)) ([fe6220e](https://github.com/NYCU-WinLab/carrel/commit/fe6220e68ee4084a567cff1021f8b8f41e228dda))
* show imported images and ISOs in quota_get ([#841](https://github.com/NYCU-WinLab/carrel/issues/841)) ([6e59802](https://github.com/NYCU-WinLab/carrel/commit/6e59802a36914fb618f07c30d7de2e940f77b391))
* **skills:** rescue applies the reset the member asked for ([#890](https://github.com/NYCU-WinLab/carrel/issues/890)) ([355050b](https://github.com/NYCU-WinLab/carrel/commit/355050ba024a596ca7b215180662842a03dbd9d9))
* skip the guest wait when machine_reset_access does not boot the VM ([#838](https://github.com/NYCU-WinLab/carrel/issues/838)) ([75611c1](https://github.com/NYCU-WinLab/carrel/commit/75611c1ccdb7a565ec95bd13e8073aa7f0e9da47))
* skip the portal read for a tenant with saved keys ([#282](https://github.com/NYCU-WinLab/carrel/issues/282)) ([#746](https://github.com/NYCU-WinLab/carrel/issues/746)) ([1cd4eed](https://github.com/NYCU-WinLab/carrel/commit/1cd4eed1aea66475293f5281eaa57f511aafd3e1))
* snapshot migration follow-ups from the [#699](https://github.com/NYCU-WinLab/carrel/issues/699) review ([#732](https://github.com/NYCU-WinLab/carrel/issues/732)) ([a0f50cd](https://github.com/NYCU-WinLab/carrel/commit/a0f50cde1f93efce97a51d626c5e2ac231954e16))
* **snapshot:** drop records whose PVE snapshot is gone ([#742](https://github.com/NYCU-WinLab/carrel/issues/742)) ([3a63407](https://github.com/NYCU-WinLab/carrel/commit/3a634078e1093113dc515cd224c728a95ccfe947))
* stop install.sh on a failed join or a node-local root key file ([#867](https://github.com/NYCU-WinLab/carrel/issues/867)) ([7271451](https://github.com/NYCU-WinLab/carrel/commit/7271451ae06357d7593eec9d8c5c75543b8021f7))
* **store:** log a failed removal of an old schema copy ([#753](https://github.com/NYCU-WinLab/carrel/issues/753)) ([b89ab19](https://github.com/NYCU-WinLab/carrel/commit/b89ab1974fb87d52b4507375e3b3452ba5b08aec))
* **store:** retry the WAL switch when two openers race ([#757](https://github.com/NYCU-WinLab/carrel/issues/757)) ([684be8c](https://github.com/NYCU-WinLab/carrel/commit/684be8ccdd82ec3f6fad84a085db3676bd4e58b6))
* **telemetry:** keep caller refusals out of span error status ([#906](https://github.com/NYCU-WinLab/carrel/issues/906)) ([4ea0940](https://github.com/NYCU-WinLab/carrel/commit/4ea0940879258aad079af51b52a745c0d8e023f3))
* tell the operator to refresh the old nodes after a join ([#872](https://github.com/NYCU-WinLab/carrel/issues/872)) ([b5186c1](https://github.com/NYCU-WinLab/carrel/commit/b5186c16511037edeffa0169a9614f93a219a648)), closes [#569](https://github.com/NYCU-WinLab/carrel/issues/569)
* write a failed node action's cause to the node journal ([#813](https://github.com/NYCU-WinLab/carrel/issues/813)) ([369a5bf](https://github.com/NYCU-WinLab/carrel/commit/369a5bfec7ae1c4494abe884459e93a8cc6c78df))


### Refactoring

* rename function to service ([#909](https://github.com/NYCU-WinLab/carrel/issues/909)) ([973bdde](https://github.com/NYCU-WinLab/carrel/commit/973bddeecbb1a37b73890fc3a09809032abfc132))

## [0.18.0](https://github.com/NYCU-WinLab/carrel/compare/v0.17.0...v0.18.0) (2026-11-27)


### Features

* cancel a running plugin operation through operation_cancel ([#721](https://github.com/NYCU-WinLab/carrel/issues/721)) ([2b6dea4](https://github.com/NYCU-WinLab/carrel/commit/2b6dea4a163bdce8f831ac2075d9f8c44a0ef94a))
* **plugins:** let a plugin declare a maximum run time for an operation ([#724](https://github.com/NYCU-WinLab/carrel/issues/724)) ([9175d61](https://github.com/NYCU-WinLab/carrel/commit/9175d614978d775e300d284bf94b950edac29c5b))
* snapshots run on the snapshot plugin ([#699](https://github.com/NYCU-WinLab/carrel/issues/699)) ([83ee859](https://github.com/NYCU-WinLab/carrel/commit/83ee85933f5811000f588ec3d04a1488039e38c0))


### Bug fixes

* **agent:** check every parent of plugin_dir ([#702](https://github.com/NYCU-WinLab/carrel/issues/702)) ([ddc8fbf](https://github.com/NYCU-WinLab/carrel/commit/ddc8fbff58b69f7a2087751428587be007677ef8))
* check a new plugin version answers before removing the old one ([#714](https://github.com/NYCU-WinLab/carrel/issues/714)) ([6079883](https://github.com/NYCU-WinLab/carrel/commit/6079883df64e46066215c1b60232ec7517ac0fa8))
* machine_unfence follow-ups from the [#694](https://github.com/NYCU-WinLab/carrel/issues/694) review ([#700](https://github.com/NYCU-WinLab/carrel/issues/700)) ([2315b33](https://github.com/NYCU-WinLab/carrel/commit/2315b337497eff0505e1d7b66a01cba946e23020))
* **plugins:** cap plugin services with TasksMax, MemoryMax and CPUQuota ([#712](https://github.com/NYCU-WinLab/carrel/issues/712)) ([0c8edfb](https://github.com/NYCU-WinLab/carrel/commit/0c8edfb4c3fc52362764fa0f38e575c4f7de6e8d))
* report plugin install errors and clean refused artifacts ([#722](https://github.com/NYCU-WinLab/carrel/issues/722)) ([ddd33f8](https://github.com/NYCU-WinLab/carrel/commit/ddd33f8851034455f498da083ec87a37d883d788))

## [0.17.0](https://github.com/NYCU-WinLab/carrel/compare/v0.16.0...v0.17.0) (2026-11-27)


### Features

* carrel remembers the plugin tools a node listed ([#696](https://github.com/NYCU-WinLab/carrel/issues/696)) ([6c69c5e](https://github.com/NYCU-WinLab/carrel/commit/6c69c5ed839e1e3f0a5f029dc7f9cec4cc19e1be))

## [0.16.0](https://github.com/NYCU-WinLab/carrel/compare/v0.15.0...v0.16.0) (2026-11-27)


### Features

* machine_unfence clears a plugin fence after checking the node ([#694](https://github.com/NYCU-WinLab/carrel/issues/694)) ([0f6daff](https://github.com/NYCU-WinLab/carrel/commit/0f6daff32f62af8b6c91b3739948bdcceac32ad4))
* **snapshot:** tools read as the core snapshot tools do ([#692](https://github.com/NYCU-WinLab/carrel/issues/692)) ([bb8671b](https://github.com/NYCU-WinLab/carrel/commit/bb8671b373abe2367b9f7fa500c6fcc75aa660f6))

## [0.15.0](https://github.com/NYCU-WinLab/carrel/compare/v0.14.1...v0.15.0) (2026-11-27)


### Features

* **agent:** plugin contract v1 and the node plugin runtime ([#667](https://github.com/NYCU-WinLab/carrel/issues/667)) ([9c51181](https://github.com/NYCU-WinLab/carrel/commit/9c511817ce43dc822f86daaf94dcc2034df003e6))
* **carrel:** plugin operations as tools, gated and run as operations ([#671](https://github.com/NYCU-WinLab/carrel/issues/671)) ([44a3867](https://github.com/NYCU-WinLab/carrel/commit/44a38679f5be62a707490889ad72650036893e89))
* **carrel:** plugin tools over HTTP ([#672](https://github.com/NYCU-WinLab/carrel/issues/672)) ([e0df505](https://github.com/NYCU-WinLab/carrel/commit/e0df50546f4177c3dbaa50ef79af15d40151fe6a))
* **deploy:** install the plugins a site lists on every agent node ([#675](https://github.com/NYCU-WinLab/carrel/issues/675)) ([245028c](https://github.com/NYCU-WinLab/carrel/commit/245028c05a2110322e00ede5d812c4fb3e42b598))
* **plugins:** an operation can run on a stopped guest, and gets the machine's facts ([#681](https://github.com/NYCU-WinLab/carrel/issues/681)) ([81cf099](https://github.com/NYCU-WinLab/carrel/commit/81cf099203827dd40d2fe4bd47c71692c9a4f677))
* **plugins:** carrel keeps a record of plugin objects, charges and holds them ([#678](https://github.com/NYCU-WinLab/carrel/issues/678)) ([3a82575](https://github.com/NYCU-WinLab/carrel/commit/3a8257575c64697258835a8ccb3045cc7f5d3780))
* **plugins:** object operations answer as core actions do ([#683](https://github.com/NYCU-WinLab/carrel/issues/683)) ([24154c4](https://github.com/NYCU-WinLab/carrel/commit/24154c44e26f02b1eef6d2d212fb06739038c781))
* **plugins:** reads and dry runs answer at once, errors carry codes ([#677](https://github.com/NYCU-WinLab/carrel/issues/677)) ([c9044c5](https://github.com/NYCU-WinLab/carrel/commit/c9044c5340c736cef21f42c7e8215ea78987978a))
* **snapshot:** the snapshot plugin, its token script and release ([#684](https://github.com/NYCU-WinLab/carrel/issues/684)) ([ea8c596](https://github.com/NYCU-WinLab/carrel/commit/ea8c596a8ff3e99999506e491742192f1ab54034))


### Bug fixes

* **plugins:** a plugin's no-record answer keeps the fence and can be retried ([#686](https://github.com/NYCU-WinLab/carrel/issues/686)) ([37d503b](https://github.com/NYCU-WinLab/carrel/commit/37d503b7edbc02fc1c2c7208246a2935857cd562))
* **snapshot:** a list that fails decides nothing ([#687](https://github.com/NYCU-WinLab/carrel/issues/687)) ([f6ab0b7](https://github.com/NYCU-WinLab/carrel/commit/f6ab0b70dbed6c873d53ca5a2de6d3e4f02a0b17))

## [0.14.1](https://github.com/NYCU-WinLab/carrel/compare/v0.14.0...v0.14.1) (2026-11-26)


### Bug fixes

* **nodes:** lock and trap the node sshd apply ([#657](https://github.com/NYCU-WinLab/carrel/issues/657)) ([99d4b6e](https://github.com/NYCU-WinLab/carrel/commit/99d4b6ef8f23a949b6b7ff3a0544c9e4161b2918))

## [0.14.0](https://github.com/NYCU-WinLab/carrel/compare/v0.13.0...v0.14.0) (2026-11-26)


### Features

* **agent:** sign agents in with lab step-ca client certificates ([#651](https://github.com/NYCU-WinLab/carrel/issues/651)) ([84ab58c](https://github.com/NYCU-WinLab/carrel/commit/84ab58ce221eba404dfd8ab1f5217095c2d6ed18))
* **b09:** turn on agent_identity with no certificate nodes yet ([#653](https://github.com/NYCU-WinLab/carrel/issues/653)) ([de27f53](https://github.com/NYCU-WinLab/carrel/commit/de27f53cc26379964b7d2290a6013b994974ddbe)), closes [#601](https://github.com/NYCU-WinLab/carrel/issues/601)

## [0.13.0](https://github.com/NYCU-WinLab/carrel/compare/v0.12.0...v0.13.0) (2026-11-26)


### Features

* **nodes:** let root on site nodes take lab SSH certificates ([#647](https://github.com/NYCU-WinLab/carrel/issues/647)) ([796ad28](https://github.com/NYCU-WinLab/carrel/commit/796ad28ad20a58928f21dfb4800bf8991c0a1fae))

## [0.12.0](https://github.com/NYCU-WinLab/carrel/compare/v0.11.0...v0.12.0) (2026-11-25)


### Features

* **agent:** route the other nodes to the agent listener ([#617](https://github.com/NYCU-WinLab/carrel/issues/617)) ([790f539](https://github.com/NYCU-WinLab/carrel/commit/790f5398d4102d3b441103cbb78e0143de859912))
* **agent:** run machine consoles through the node agent ([#628](https://github.com/NYCU-WinLab/carrel/issues/628)) ([88df7cf](https://github.com/NYCU-WinLab/carrel/commit/88df7cfc771be250e0687a148c03514126dadc9e))
* **agent:** ship and install carrel-agent on the first exit node ([#615](https://github.com/NYCU-WinLab/carrel/issues/615)) ([aa1e2a5](https://github.com/NYCU-WinLab/carrel/commit/aa1e2a52741a424f3d4e7fecfee2188c0cfc9963))
* **agent:** version the protocol between the control plane and the agent ([#616](https://github.com/NYCU-WinLab/carrel/issues/616)) ([8effe35](https://github.com/NYCU-WinLab/carrel/commit/8effe35de895823680d25ed5289c766a2cc00b0a))
* **backup:** run the nightly backup in the serving process so it reaches node agents ([#621](https://github.com/NYCU-WinLab/carrel/issues/621)) ([59cb163](https://github.com/NYCU-WinLab/carrel/commit/59cb163852f7e78da8d8bfa4200d962c37679c47))
* cancel an operation that has changed nothing ([#589](https://github.com/NYCU-WinLab/carrel/issues/589)) ([26f7b5a](https://github.com/NYCU-WinLab/carrel/commit/26f7b5aa60d269f53b372501b717996b5044164f))
* **carrel:** re-seal and count function values per function_env_key ([#612](https://github.com/NYCU-WinLab/carrel/issues/612)) ([0acfbbc](https://github.com/NYCU-WinLab/carrel/commit/0acfbbcd65807aa8abef33c6bdaf10f83923883c)), closes [#599](https://github.com/NYCU-WinLab/carrel/issues/599)
* node agent routes on their own TLS listener, and carrel-agent ([#613](https://github.com/NYCU-WinLab/carrel/issues/613)) ([0c180c3](https://github.com/NYCU-WinLab/carrel/commit/0c180c3e2fd043785eaacdc0bde4b5afbc84f94b))
* **node:** keep the desired state with a revision and replay it at boot ([#619](https://github.com/NYCU-WinLab/carrel/issues/619)) ([6417ca4](https://github.com/NYCU-WinLab/carrel/commit/6417ca4dd540369908c5773c5443781b2d7cdedd))
* **nodes:** reach the gateway, the jump host and the backup target with a service key ([#622](https://github.com/NYCU-WinLab/carrel/issues/622)) ([9e2405c](https://github.com/NYCU-WinLab/carrel/commit/9e2405c4dfefb3f30db0e244c73fd0629b9ddc4c))
* report what each site can do and gate tools on it ([#618](https://github.com/NYCU-WinLab/carrel/issues/618)) ([f67a71e](https://github.com/NYCU-WinLab/carrel/commit/f67a71ebdd6f0d84342bd0d92051ef5a1e0b50d9))
* rotate the function environment key and fail versions no key opens ([#597](https://github.com/NYCU-WinLab/carrel/issues/597)) ([e2cb487](https://github.com/NYCU-WinLab/carrel/commit/e2cb487e6d1e1f1c206bd9e7592736efcae8afde))
* route node calls through an agent hub, with SSH unchanged ([#611](https://github.com/NYCU-WinLab/carrel/issues/611)) ([7e7efde](https://github.com/NYCU-WinLab/carrel/commit/7e7efde3f4e4b98cbf2b28a13daca25ceb3a0d92))


### Bug fixes

* **agent:** bound a silent network loss on console streams with TCP keepalive ([#636](https://github.com/NYCU-WinLab/carrel/issues/636)) ([b79ebbe](https://github.com/NYCU-WinLab/carrel/commit/b79ebbea4cf4cadaecf7dea74347b19326afa404))
* **agent:** fail a console stream at once when its agent process is replaced ([#635](https://github.com/NYCU-WinLab/carrel/issues/635)) ([07b363b](https://github.com/NYCU-WinLab/carrel/commit/07b363bcc141060ce41e672f7bfd2ef64c42de7f))
* check branch and event when a workflow reads release or version status ([#598](https://github.com/NYCU-WinLab/carrel/issues/598)) ([0c2ebe7](https://github.com/NYCU-WinLab/carrel/commit/0c2ebe7e94b1ac3bf041230f896aabe8897aa396))
* flush a function version to disk before marking it built ([#596](https://github.com/NYCU-WinLab/carrel/issues/596)) ([a67ac64](https://github.com/NYCU-WinLab/carrel/commit/a67ac647bde552f5f287a69c747be75bf9db0f2d))
* hide host paths from function_logs and quote registry passwords with jq ([#608](https://github.com/NYCU-WinLab/carrel/issues/608)) ([bb3bbec](https://github.com/NYCU-WinLab/carrel/commit/bb3bbecde0a134fbd1dfd9102e068905f4d1f0e4))
* keep the complete backup of a day when a later one lacks node files ([#633](https://github.com/NYCU-WinLab/carrel/issues/633)) ([867dcb4](https://github.com/NYCU-WinLab/carrel/commit/867dcb448c1e16eb73ff7b38aeb877d9341bacdc))
* **node-agent:** keep desired-revision.json in step with desired.json ([#637](https://github.com/NYCU-WinLab/carrel/issues/637)) ([aeb3162](https://github.com/NYCU-WinLab/carrel/commit/aeb31629ec1270569caa0fe986f12c46e92beb72))
* **node-agent:** replay the site IPv6 tunnel at boot, skip it on a former exit node ([#634](https://github.com/NYCU-WinLab/carrel/issues/634)) ([bb71b5d](https://github.com/NYCU-WinLab/carrel/commit/bb71b5dff28c723748d4694eece381fd050f23a9))
* **node-agent:** skip boot replay after a partial reconcile ([#632](https://github.com/NYCU-WinLab/carrel/issues/632)) ([e2c10e8](https://github.com/NYCU-WinLab/carrel/commit/e2c10e808f10365f5330c96f966a42156b3be6f9))
* pick a function only by the header the gateway sets ([#593](https://github.com/NYCU-WinLab/carrel/issues/593)) ([97099c2](https://github.com/NYCU-WinLab/carrel/commit/97099c29da2a45bf099224438a773283de2e0dbf))
* retry only function builds that failed for a reason that heals ([#610](https://github.com/NYCU-WinLab/carrel/issues/610)) ([c6e1b47](https://github.com/NYCU-WinLab/carrel/commit/c6e1b47d152e979fb45ab928a3addac041d57c6c))
* stop the image merge when a function build is cancelled ([#594](https://github.com/NYCU-WinLab/carrel/issues/594)) ([e30c403](https://github.com/NYCU-WinLab/carrel/commit/e30c4039378fd200d13a6816fc9796285a663f57))
* sweep stuck deleting records on every reconcile pass ([#591](https://github.com/NYCU-WinLab/carrel/issues/591)) ([4f0eeb8](https://github.com/NYCU-WinLab/carrel/commit/4f0eeb87c1004708032e53010636f424e9052961))
* try a failed function build twice more before failing the version ([#607](https://github.com/NYCU-WinLab/carrel/issues/607)) ([ac198db](https://github.com/NYCU-WinLab/carrel/commit/ac198dbcae1c21011a45b51593c6f7f4c08ed973))

## [0.11.0](https://github.com/NYCU-WinLab/carrel/compare/v0.10.0...v0.11.0) (2026-11-25)


### Features

* add done to every operation ([#588](https://github.com/NYCU-WinLab/carrel/issues/588)) ([724d588](https://github.com/NYCU-WinLab/carrel/commit/724d58820e618d127690acfc7f506f7c4e7811ae))
* **admin:** machine_migrate moves a machine to another node ([#105](https://github.com/NYCU-WinLab/carrel/issues/105)) ([d137aea](https://github.com/NYCU-WinLab/carrel/commit/d137aeabbc30cc02dbd76651a92452814d597b56))
* **admin:** node_drain and node_undrain ([#106](https://github.com/NYCU-WinLab/carrel/issues/106)) ([5c58b88](https://github.com/NYCU-WinLab/carrel/commit/5c58b88bff017c9688128bce757c23d98655b139))
* **admin:** platform_power shuts down and starts every tenant machine ([#194](https://github.com/NYCU-WinLab/carrel/issues/194)) ([0264953](https://github.com/NYCU-WinLab/carrel/commit/0264953aec2ecf32f404c760790efb737311db23))
* **b09:** turn on site IPv6 with N0Ball's /44 ([#142](https://github.com/NYCU-WinLab/carrel/issues/142)) ([#392](https://github.com/NYCU-WinLab/carrel/issues/392)) ([4a9a853](https://github.com/NYCU-WinLab/carrel/commit/4a9a853c0396d859aeea3dfac1af8e7605c3326b))
* **backups:** freeze a stopped machine to PBS and thaw it later ([#190](https://github.com/NYCU-WinLab/carrel/issues/190)) ([#191](https://github.com/NYCU-WinLab/carrel/issues/191)) ([f0e9b14](https://github.com/NYCU-WinLab/carrel/commit/f0e9b14df104ca78ebc110939b5b2a7977c8dad0))
* **capacity:** count snapshots at the bytes they hold and report a storage watermark ([#286](https://github.com/NYCU-WinLab/carrel/issues/286)) ([c97e232](https://github.com/NYCU-WinLab/carrel/commit/c97e2322d63d77cd616cd2e5749a37779f798bc4))
* **carrel:** add admin tool to backfill ssh_user_ca on old VMs ([#484](https://github.com/NYCU-WinLab/carrel/issues/484)) ([2fca099](https://github.com/NYCU-WinLab/carrel/commit/2fca099a30993c1729a4836918e9b098610bfb44))
* **carrel:** add alias_confirmed override to machine_ca_backfill ([#504](https://github.com/NYCU-WinLab/carrel/issues/504)) ([dc1bfc1](https://github.com/NYCU-WinLab/carrel/commit/dc1bfc1536f574c8278129b555a881c0a418fbae))
* **carrel:** app_link deploys from GitLab CI with its OIDC token ([#268](https://github.com/NYCU-WinLab/carrel/issues/268)) ([7f401f8](https://github.com/NYCU-WinLab/carrel/commit/7f401f86add721cc1009c5c3563ab907ddc23607))
* **carrel:** app_link pull mode deploys from any git repository ([#271](https://github.com/NYCU-WinLab/carrel/issues/271)) ([e46fd61](https://github.com/NYCU-WinLab/carrel/commit/e46fd6115b40fc600264410a4bb4e4334f568ea6))
* **carrel:** function tools and the function host endpoints ([#248](https://github.com/NYCU-WinLab/carrel/issues/248)) ([7d97d08](https://github.com/NYCU-WinLab/carrel/commit/7d97d08713a6ea496ec01a12a21526da3525ac15))
* **carrel:** function_env sets a function's environment through a single-use link ([#255](https://github.com/NYCU-WinLab/carrel/issues/255)) ([5150a23](https://github.com/NYCU-WinLab/carrel/commit/5150a23580c5a730fc70587784691fb1648e7ec5))
* **carrel:** function_link deploys a function on every push with GitHub OIDC ([#261](https://github.com/NYCU-WinLab/carrel/issues/261)) ([8cc7e13](https://github.com/NYCU-WinLab/carrel/commit/8cc7e1368ce43fce0616ea04a6ee64636e1c4e38))
* **carrel:** function_logs reads a function's output from its host ([#253](https://github.com/NYCU-WinLab/carrel/issues/253)) ([a173f47](https://github.com/NYCU-WinLab/carrel/commit/a173f475fb7f9b1270e28e5c3183f78f5a6b958e))
* **carrel:** function_registry pulls a function's image from a private registry ([#258](https://github.com/NYCU-WinLab/carrel/issues/258)) ([c51bcef](https://github.com/NYCU-WinLab/carrel/commit/c51bcef0081b02e261a0e5d6d69a14baede46706))
* **carrel:** publish a function with domain_add ([#250](https://github.com/NYCU-WinLab/carrel/issues/250)) ([25a20f1](https://github.com/NYCU-WinLab/carrel/commit/25a20f117ecd26711dbd892f903e468c64ea1c9e))
* **carrel:** pull mode follow-ups from the [#271](https://github.com/NYCU-WinLab/carrel/issues/271) review ([#276](https://github.com/NYCU-WinLab/carrel/issues/276)) ([28d319d](https://github.com/NYCU-WinLab/carrel/commit/28d319d03485fa8cc4f35250ee4cb77b07c7a079))
* **carrel:** raise default quota and use x86-64-v3 ([#264](https://github.com/NYCU-WinLab/carrel/issues/264)) ([77f896a](https://github.com/NYCU-WinLab/carrel/commit/77f896a8971594476250d637aa41dc19e630e0fb))
* **carrel:** runner_add starts a GitHub or GitLab runner on a machine ([#270](https://github.com/NYCU-WinLab/carrel/issues/270)) ([b0f2831](https://github.com/NYCU-WinLab/carrel/commit/b0f2831a97725aa80e42f7d77508908834e1f1c8)), closes [#267](https://github.com/NYCU-WinLab/carrel/issues/267)
* **carrel:** show the site IPv6 tunnel status ([#343](https://github.com/NYCU-WinLab/carrel/issues/343)) ([1be68d4](https://github.com/NYCU-WinLab/carrel/commit/1be68d4c8122401fa0c41c2271c5430509fd4e96))
* **carrel:** use the creator's portal key when a creation names none ([#281](https://github.com/NYCU-WinLab/carrel/issues/281)) ([10bbbab](https://github.com/NYCU-WinLab/carrel/commit/10bbbab7fcb94c0749f895afa9bf95cd13dadf87))
* Cloudflare proxy switch for special domains ([#167](https://github.com/NYCU-WinLab/carrel/issues/167)) ([1dca030](https://github.com/NYCU-WinLab/carrel/commit/1dca030b34d123d07c040f8861f9f7fdde901f7c))
* delegated names with on-demand certificates ([#165](https://github.com/NYCU-WinLab/carrel/issues/165)) ([78f12bd](https://github.com/NYCU-WinLab/carrel/commit/78f12bdd03b004430c5f0a846134c1ee10a415ab))
* **delete:** report a failed post-delete reconcile as a warning in the result ([#330](https://github.com/NYCU-WinLab/carrel/issues/330)) ([d43675c](https://github.com/NYCU-WinLab/carrel/commit/d43675c35987bfe309900b81c4972c277704373e))
* **deployments:** a publication can target a virtual address ([#151](https://github.com/NYCU-WinLab/carrel/issues/151)) ([#153](https://github.com/NYCU-WinLab/carrel/issues/153)) ([0a6fb08](https://github.com/NYCU-WinLab/carrel/commit/0a6fb089b95df3834be3821c19f7a8ad117e695f))
* describe the HTTP routes with OpenAPI and serve the document ([#581](https://github.com/NYCU-WinLab/carrel/issues/581)) ([f6894b0](https://github.com/NYCU-WinLab/carrel/commit/f6894b02841cf54ee87183d7e5fe88d17c6ea07c)), closes [#556](https://github.com/NYCU-WinLab/carrel/issues/556)
* **domains:** admins move a special domain grant to another tenant ([#185](https://github.com/NYCU-WinLab/carrel/issues/185)) ([a329f1b](https://github.com/NYCU-WinLab/carrel/commit/a329f1b9eba183cdd08394ed4be345ddaa8cc847))
* **domains:** catch-all name for an in-tenant ingress controller ([#97](https://github.com/NYCU-WinLab/carrel/issues/97)) ([d8c0628](https://github.com/NYCU-WinLab/carrel/commit/d8c06286f26812bfd525bbe93b9081c6da3e536c))
* **domains:** grant winlab.tw and www.winlab.tw as exact special names ([#183](https://github.com/NYCU-WinLab/carrel/issues/183)) ([14ef979](https://github.com/NYCU-WinLab/carrel/commit/14ef979f87a1d14db1a903198db6d7e9f693e2db))
* export telemetry to any OTLP collector ([#587](https://github.com/NYCU-WinLab/carrel/issues/587)) ([61371a2](https://github.com/NYCU-WinLab/carrel/commit/61371a267112939f6db7ed10f36c70913b6134be))
* **fn:** function host daemon that wakes functions from snapshots ([#223](https://github.com/NYCU-WinLab/carrel/issues/223)) ([5a38740](https://github.com/NYCU-WinLab/carrel/commit/5a38740c44b28729191ae24807efd358769ccbc8))
* **fn:** give functions a filtered route to the internet ([#228](https://github.com/NYCU-WinLab/carrel/issues/228)) ([f85df44](https://github.com/NYCU-WinLab/carrel/commit/f85df44916cbd96af9f3cb59a1f5578f38e1eb87))
* **fn:** host agent that applies the control plane's desired state ([#246](https://github.com/NYCU-WinLab/carrel/issues/246)) ([43bf919](https://github.com/NYCU-WinLab/carrel/commit/43bf919f6184d1b5bbbe63d8d8aca9ebe20b545b))
* **fn:** pull images without Docker, straight into the file system ([#233](https://github.com/NYCU-WinLab/carrel/issues/233)) ([79459e0](https://github.com/NYCU-WinLab/carrel/commit/79459e0831b80073bb6a7396cb860a52bba5c9e4))
* **fn:** run every function instance under the Firecracker jailer ([#224](https://github.com/NYCU-WinLab/carrel/issues/224)) ([07807a7](https://github.com/NYCU-WinLab/carrel/commit/07807a7b6f67eee896263d5f54e0f7ee0abd5b92))
* **images:** fetch container and downloader (PLAN 7.8 step 5) ([#110](https://github.com/NYCU-WinLab/carrel/issues/110)) ([8a6c66a](https://github.com/NYCU-WinLab/carrel/commit/8a6c66abd92b0d97ff4dc6696df1c120dddc7de9))
* **images:** image_import and VMs that boot a tenant cloud image ([#121](https://github.com/NYCU-WinLab/carrel/issues/121)) ([26d7931](https://github.com/NYCU-WinLab/carrel/commit/26d79311cbcead30dc9f1430d1dfcd4a06646010))
* **images:** name scope and kind apart, tenant:image:&lt;name&gt; and tenant:iso:&lt;name&gt; ([#182](https://github.com/NYCU-WinLab/carrel/issues/182)) ([#206](https://github.com/NYCU-WinLab/carrel/issues/206)) ([80c46db](https://github.com/NYCU-WinLab/carrel/commit/80c46db65c554716b9fae891d1cb61ec95ac2bd3))
* **images:** Talos and other images without SSH ([#94](https://github.com/NYCU-WinLab/carrel/issues/94)) ([#124](https://github.com/NYCU-WinLab/carrel/issues/124)) ([2c6a251](https://github.com/NYCU-WinLab/carrel/commit/2c6a2517dc0c0bc9079e1bd7a3924f0fa6f08a31))
* **ipv6:** configurable site block with a tenant pool and per-tenant blocks ([#142](https://github.com/NYCU-WinLab/carrel/issues/142)) ([#389](https://github.com/NYCU-WinLab/carrel/issues/389)) ([662e2dd](https://github.com/NYCU-WinLab/carrel/commit/662e2dd48ce2ca5ce2118374bd130932aafd228a))
* **jump:** admit lab SSH certificates on the jump host ([#357](https://github.com/NYCU-WinLab/carrel/issues/357)) ([5b02b4e](https://github.com/NYCU-WinLab/carrel/commit/5b02b4eccebca9055fccb19c4fbad7d9a60c4ea3))
* **jump:** jump-sync.py refuses a write older than the one it holds ([#385](https://github.com/NYCU-WinLab/carrel/issues/385)) ([904a17b](https://github.com/NYCU-WinLab/carrel/commit/904a17b88709ba67721e6bac9c853145c4e509e4))
* **jump:** report a pending jump sync in key and access tool results ([#393](https://github.com/NYCU-WinLab/carrel/issues/393)) ([7de87bf](https://github.com/NYCU-WinLab/carrel/commit/7de87bf6016a6fba3ea4bc4807a397ece5a18596))
* **jump:** send a generation number with each jump sync and certs request ([#391](https://github.com/NYCU-WinLab/carrel/issues/391)) ([a80b1d3](https://github.com/NYCU-WinLab/carrel/commit/a80b1d3056286181c19c57a774425029cba9ef8d))
* **keycloak:** resolve a portal username to its Keycloak sub ([#508](https://github.com/NYCU-WinLab/carrel/issues/508)) ([2d693e5](https://github.com/NYCU-WinLab/carrel/commit/2d693e5f92ea68cdcf06dbf27f7567a2816d12a8))
* **keys:** group members reach existing machines through carrel-keys ([#209](https://github.com/NYCU-WinLab/carrel/issues/209)) ([#210](https://github.com/NYCU-WinLab/carrel/issues/210)) ([60bdb88](https://github.com/NYCU-WinLab/carrel/commit/60bdb88fbf902074861a425c2acb6766c74029ca))
* machine_rename ([#168](https://github.com/NYCU-WinLab/carrel/issues/168)) ([0e5a4f3](https://github.com/NYCU-WinLab/carrel/commit/0e5a4f39c0079c3fccc38edc551e99bc61f17085))
* **machines:** browser console through a single-use, login-bound link ([#120](https://github.com/NYCU-WinLab/carrel/issues/120)) ([a9baf28](https://github.com/NYCU-WinLab/carrel/commit/a9baf28f145ad0950690234476f8a009011bdd06))
* **machines:** install a VM from an imported ISO ([#119](https://github.com/NYCU-WinLab/carrel/issues/119)) ([9fa66e9](https://github.com/NYCU-WinLab/carrel/commit/9fa66e944d09c97d062a953bd1af8fdf85d92350))
* **machines:** keep exact cloud-init files and restore them before boot ([#104](https://github.com/NYCU-WinLab/carrel/issues/104)) ([9522af4](https://github.com/NYCU-WinLab/carrel/commit/9522af434feb5bbcaa5b7cc2ffd043fe57a8c10c))
* **machines:** new VMs and CTs trust the lab SSH CA for their creator ([#332](https://github.com/NYCU-WinLab/carrel/issues/332)) ([974f49e](https://github.com/NYCU-WinLab/carrel/commit/974f49e9d1f68a8fdb85043ad5c2464ab10f5e0a))
* **machines:** new VMs and CTs use the site's package mirror ([#139](https://github.com/NYCU-WinLab/carrel/issues/139)) ([e34e6b8](https://github.com/NYCU-WinLab/carrel/commit/e34e6b86352529ff561685c6717c783a5071dee4))
* **machines:** public_ssh false reaches a machine through the jump host ([#114](https://github.com/NYCU-WinLab/carrel/issues/114)) ([95afa23](https://github.com/NYCU-WinLab/carrel/commit/95afa2366697cec9fb6b4241823ebe06864c728e))
* **mcp:** list whoami on /mcp/read-only ([#480](https://github.com/NYCU-WinLab/carrel/issues/480)) ([5956484](https://github.com/NYCU-WinLab/carrel/commit/595648473f38529c0551269c23c9719ba22c534c))
* **mcp:** shrink the member tool list with a core toolset and a read-only endpoint ([#453](https://github.com/NYCU-WinLab/carrel/issues/453)) ([45e0c5a](https://github.com/NYCU-WinLab/carrel/commit/45e0c5ab738143dc7b59c5ca9acfa0ea0639db2d))
* **mcp:** suggest unused features in tool results ([#215](https://github.com/NYCU-WinLab/carrel/issues/215)) ([a035929](https://github.com/NYCU-WinLab/carrel/commit/a035929eab635360f9fb80d8e63a289789c577cf))
* **memory:** keep the balloon device on VMs and record what each node's guests need ([#288](https://github.com/NYCU-WinLab/carrel/issues/288)) ([bc5a5f6](https://github.com/NYCU-WinLab/carrel/commit/bc5a5f6d0430b20b9969f0e41bdef07b17652cb0))
* **netbox:** name a machine's disk by its Proxmox volume ([#175](https://github.com/NYCU-WinLab/carrel/issues/175)) ([#177](https://github.com/NYCU-WinLab/carrel/issues/177)) ([e0acc33](https://github.com/NYCU-WinLab/carrel/commit/e0acc338311642e71f7af0bf7529c3ad04eeb0be))
* **netbox:** names and descriptions read like words ([#173](https://github.com/NYCU-WinLab/carrel/issues/173)) ([7fe0b04](https://github.com/NYCU-WinLab/carrel/commit/7fe0b0406842081a2399155387618a78b29d3abf))
* **netbox:** record the machine address's internal DNS name ([#172](https://github.com/NYCU-WinLab/carrel/issues/172)) ([5f518c3](https://github.com/NYCU-WinLab/carrel/commit/5f518c3575327222fbe4d6b38425ea6a044634f8))
* **netbox:** sync client VPN addresses to NetBox ([#184](https://github.com/NYCU-WinLab/carrel/issues/184)) ([#187](https://github.com/NYCU-WinLab/carrel/issues/187)) ([9df05f0](https://github.com/NYCU-WinLab/carrel/commit/9df05f084f277607d81130a1b17d4f6aba9f564e))
* **netbox:** sync each tenant's client VPN as a WireGuard tunnel ([#184](https://github.com/NYCU-WinLab/carrel/issues/184)) ([#196](https://github.com/NYCU-WinLab/carrel/issues/196)) ([93e276b](https://github.com/NYCU-WinLab/carrel/commit/93e276b7b74fb4e8cde994c396938b13e7471c48))
* **netbox:** sync machines, networks and addresses to NetBox ([#141](https://github.com/NYCU-WinLab/carrel/issues/141)) ([#143](https://github.com/NYCU-WinLab/carrel/issues/143)) ([641d6fc](https://github.com/NYCU-WinLab/carrel/commit/641d6fc5dc3413da42f392614c961470ced24287))
* **netbox:** sync start_on_boot, platform, device, virtual disk and MAC address ([#145](https://github.com/NYCU-WinLab/carrel/issues/145)) ([276af60](https://github.com/NYCU-WinLab/carrel/commit/276af60f60d0167433a41c6ac58c1e87d99faf3b))
* **netbox:** sync tenants and VNIs as NetBox tenants and L2VPNs ([#181](https://github.com/NYCU-WinLab/carrel/issues/181)) ([#205](https://github.com/NYCU-WinLab/carrel/issues/205)) ([0203771](https://github.com/NYCU-WinLab/carrel/commit/0203771a4fce8610e2c71fed03c7d489984be4f1))
* **netbox:** write each tenant's Keycloak subject to a custom field ([#283](https://github.com/NYCU-WinLab/carrel/issues/283)) ([20be27b](https://github.com/NYCU-WinLab/carrel/commit/20be27b384c3c02d1dde27157c6b2e8f6b6457f9))
* **network:** client VPN, WireGuard per tenant on the exit node ([#103](https://github.com/NYCU-WinLab/carrel/issues/103)) ([#157](https://github.com/NYCU-WinLab/carrel/issues/157)) ([3c54d1f](https://github.com/NYCU-WinLab/carrel/commit/3c54d1ff81df7404774ee57a15ce7ae36607b419))
* **network:** let restricted machines keep private NICs ([#76](https://github.com/NYCU-WinLab/carrel/issues/76)) ([aa8e9c3](https://github.com/NYCU-WinLab/carrel/commit/aa8e9c37ecf199b7e82a144e51efcbb9e7c155bf))
* **network:** platform SSH jump host for machines without a public port ([#107](https://github.com/NYCU-WinLab/carrel/issues/107)) ([4515553](https://github.com/NYCU-WinLab/carrel/commit/451555396ab2f4ee9db41736d28c37af88b7de53))
* **network:** public IP per machine with 1:1 NAT ([#91](https://github.com/NYCU-WinLab/carrel/issues/91)) ([#178](https://github.com/NYCU-WinLab/carrel/issues/178)) ([104dced](https://github.com/NYCU-WinLab/carrel/commit/104dced2995dafb2993f0cd4032c1f40ce54f3da))
* **network:** publish a port or domain at a virtual address ([#146](https://github.com/NYCU-WinLab/carrel/issues/146)) ([#150](https://github.com/NYCU-WinLab/carrel/issues/150)) ([a9f9404](https://github.com/NYCU-WinLab/carrel/commit/a9f94047770ab868f76abf29d345d991b55996ae))
* **network:** route a site IPv6 /48 to opted-in machines over a WireGuard tunnel ([#335](https://github.com/NYCU-WinLab/carrel/issues/335)) ([ae31843](https://github.com/NYCU-WinLab/carrel/commit/ae31843509ae7d161219a0315a4b615b6bffccc7))
* **network:** tenants reach public ports from inside; nodes take SSH keys only ([#137](https://github.com/NYCU-WinLab/carrel/issues/137)) ([6b261ee](https://github.com/NYCU-WinLab/carrel/commit/6b261ee311eab3be73c12abcd93116ff239596af))
* **network:** virtual addresses for HA services inside a tenant ([#99](https://github.com/NYCU-WinLab/carrel/issues/99)) ([6fb9c64](https://github.com/NYCU-WinLab/carrel/commit/6fb9c643f02c8295438515463a259ca675e487bb))
* **node-agent:** add ca_backfill op that writes the lab SSH user CA into a stopped VM disk ([#470](https://github.com/NYCU-WinLab/carrel/issues/470)) ([75ffa3a](https://github.com/NYCU-WinLab/carrel/commit/75ffa3aab1ba062eb69499afab396ef3295ec5b2))
* **node-agent:** withdraw the IPv6 default route on a stale tunnel handshake ([#342](https://github.com/NYCU-WinLab/carrel/issues/342)) ([907309f](https://github.com/NYCU-WinLab/carrel/commit/907309fdb7f0e48067a5f038e7c9b1b58557ad4d))
* **nodes:** turn ksmtuned off in the node setup ([#412](https://github.com/NYCU-WinLab/carrel/issues/412)) ([78e5f48](https://github.com/NYCU-WinLab/carrel/commit/78e5f48792205d48265aea8a3bafe1118306ec11)), closes [#397](https://github.com/NYCU-WinLab/carrel/issues/397)
* publish release archives and deploy a release by its tag ([#578](https://github.com/NYCU-WinLab/carrel/issues/578)) ([31af335](https://github.com/NYCU-WinLab/carrel/commit/31af335ec8f84ffd8e52524176816c82e929b30d))
* **quota:** count snapshot_gb at the space snapshots hold ([#295](https://github.com/NYCU-WinLab/carrel/issues/295)) ([da21211](https://github.com/NYCU-WinLab/carrel/commit/da212110903612054169e1df81396b19734a297e))
* report the release of the control plane and of every node's programs ([#586](https://github.com/NYCU-WinLab/carrel/issues/586)) ([5e757fe](https://github.com/NYCU-WinLab/carrel/commit/5e757fe7abd0fb925bd68602639c0f093cd2aefd))
* special domains for exact and wildcard names ([#159](https://github.com/NYCU-WinLab/carrel/issues/159)) ([7f8c3cf](https://github.com/NYCU-WinLab/carrel/commit/7f8c3cfa3472cc3818ba91ef28fe16a2bceb8bfc))
* special ports and SRV records ([#162](https://github.com/NYCU-WinLab/carrel/issues/162)) ([d8dceee](https://github.com/NYCU-WinLab/carrel/commit/d8dceee338d40dfca87521505f670f4409757709))
* **ssh-ca:** machine_access grants and revokes certificate logins per machine ([#334](https://github.com/NYCU-WinLab/carrel/issues/334)) ([4965959](https://github.com/NYCU-WinLab/carrel/commit/4965959c7e6b9b8c8d2ac2dc5beefee3b47ede26))
* **ssh-ca:** project tenants' machines admit the whole project group (project:&lt;name&gt;) ([#333](https://github.com/NYCU-WinLab/carrel/issues/333)) ([13fc66d](https://github.com/NYCU-WinLab/carrel/commit/13fc66dff34585b178a653f4752e5c270551cd2d))
* **storage:** keep CT templates on the site's content storage ([#100](https://github.com/NYCU-WinLab/carrel/issues/100)) ([d7dbd2e](https://github.com/NYCU-WinLab/carrel/commit/d7dbd2e8c08e81d2d91684261a00c15bf0056043))
* **telemetry:** send one span per tool call ([#293](https://github.com/NYCU-WinLab/carrel/issues/293)) ([9296e36](https://github.com/NYCU-WinLab/carrel/commit/9296e367196abca3aacb37de9de581dc7ba17ccb))
* **telemetry:** send WARN and ERROR logs and each node's capacity to an OTLP collector ([#287](https://github.com/NYCU-WinLab/carrel/issues/287)) ([dcaf2ee](https://github.com/NYCU-WinLab/carrel/commit/dcaf2ee5a898b15e6b5edff9be70c4270b0edef3))
* **theme:** soft grayscale from ui.winlab.tw ([#214](https://github.com/NYCU-WinLab/carrel/issues/214)) ([fbada0b](https://github.com/NYCU-WinLab/carrel/commit/fbada0b02053cb74d23cff9b5f3c31ba84e4d105))
* zone_add reads the token from the control plane ([#164](https://github.com/NYCU-WinLab/carrel/issues/164)) ([74812b8](https://github.com/NYCU-WinLab/carrel/commit/74812b8576b979c76c8052564052c2addf92daa1))
* zones for special domains ([#160](https://github.com/NYCU-WinLab/carrel/issues/160)) ([536d198](https://github.com/NYCU-WinLab/carrel/commit/536d1987a7100ca348459f53c14d0adb6ad30315))


### Bug fixes

* **admin:** a second drain reuses moves that are still queued ([#109](https://github.com/NYCU-WinLab/carrel/issues/109)) ([5bf644f](https://github.com/NYCU-WinLab/carrel/commit/5bf644fe13a615d7ba48953ed7e5d71241c65f45))
* **admin:** platform_power follow-ups from the [#194](https://github.com/NYCU-WinLab/carrel/issues/194) review ([#195](https://github.com/NYCU-WinLab/carrel/issues/195)) ([#199](https://github.com/NYCU-WinLab/carrel/issues/199)) ([c70cad7](https://github.com/NYCU-WinLab/carrel/commit/c70cad717dfbd61c010d582182568cbcabd1c8cc))
* **apps:** the install line passes the agent token on standard input ([#33](https://github.com/NYCU-WinLab/carrel/issues/33)) ([#152](https://github.com/NYCU-WinLab/carrel/issues/152)) ([2a9596b](https://github.com/NYCU-WinLab/carrel/commit/2a9596b77cb5ae5276ed78f42b7022c94b26f7ad))
* **ca-backfill:** one Keycloak lookup per call, docs and alias regression test ([#528](https://github.com/NYCU-WinLab/carrel/issues/528)) ([8d04515](https://github.com/NYCU-WinLab/carrel/commit/8d04515dd2c48af1a8a4e3bc65a66e5537113d4a))
* **ca-backfill:** refuse alias_confirmed on a project tenant ([#527](https://github.com/NYCU-WinLab/carrel/issues/527)) ([2459dad](https://github.com/NYCU-WinLab/carrel/commit/2459dad68135bf4d802d4241fa64cc5e417a7113))
* **ca-backfill:** skip and report machines deleted or replaced during a run ([#538](https://github.com/NYCU-WinLab/carrel/issues/538)) ([3b3fe47](https://github.com/NYCU-WinLab/carrel/commit/3b3fe473e151ba453c8982abbbafbe170615dcb9))
* **ca-backfill:** skip when a tenant records more than one username ([#525](https://github.com/NYCU-WinLab/carrel/issues/525)) ([af812aa](https://github.com/NYCU-WinLab/carrel/commit/af812aa9ce799e04db6d570b4da43d23babe4d43))
* **ca:** check backfill owner against the tenant's Keycloak sub ([#521](https://github.com/NYCU-WinLab/carrel/issues/521)) ([361f270](https://github.com/NYCU-WinLab/carrel/commit/361f270c2ed2d1ed5b32bef9688ab222c31aae60))
* **ca:** count CA-created VMs without ca_sync as username records ([#506](https://github.com/NYCU-WinLab/carrel/issues/506)) ([5fb8f54](https://github.com/NYCU-WinLab/carrel/commit/5fb8f542da9b1df3e068396eb0f21025c9794958))
* **ca:** count only VMs with a positive creation marker as username evidence ([#507](https://github.com/NYCU-WinLab/carrel/issues/507)) ([772a82b](https://github.com/NYCU-WinLab/carrel/commit/772a82be57d2643b0192ccf1c1defe1789a2c4de))
* **ca:** fix the machine_ca_backfill target set at run start ([#540](https://github.com/NYCU-WinLab/carrel/issues/540)) ([b7c469f](https://github.com/NYCU-WinLab/carrel/commit/b7c469f5b4ec1acb07c93fdf62d45e03045ce2d8))
* **capacity:** count snapshots being taken in the node headroom ([#353](https://github.com/NYCU-WinLab/carrel/issues/353)) ([b576b8a](https://github.com/NYCU-WinLab/carrel/commit/b576b8ab40a4368e28f4369f5868baec8bc0e257))
* **carrel:** a relinked pull app builds the branch head again ([#273](https://github.com/NYCU-WinLab/carrel/issues/273)) ([9b7865f](https://github.com/NYCU-WinLab/carrel/commit/9b7865f355014bbeb25050e1164eabeb18a34356))
* **carrel:** check backfill owner against a lossless username record ([#496](https://github.com/NYCU-WinLab/carrel/issues/496)) ([18436e8](https://github.com/NYCU-WinLab/carrel/commit/18436e8d4b6d4d81622de70ff9ad273d81b9d1d1))
* **carrel:** log unknown panics with a stack and return code internal ([#452](https://github.com/NYCU-WinLab/carrel/issues/452)) ([172237b](https://github.com/NYCU-WinLab/carrel/commit/172237b588b2b3dc8cc8308d2255005ec7d0e707))
* **carrel:** longest GitLab issuer wins, protected_only, no "." repo names ([#275](https://github.com/NYCU-WinLab/carrel/issues/275)) ([ead966b](https://github.com/NYCU-WinLab/carrel/commit/ead966b290cdf6a91bb79ca152f23f8c1e1557e4)), closes [#269](https://github.com/NYCU-WinLab/carrel/issues/269)
* **carrel:** release the writer during node I/O in machine_ca_backfill ([#511](https://github.com/NYCU-WinLab/carrel/issues/511)) ([7aeb350](https://github.com/NYCU-WinLab/carrel/commit/7aeb350439b0ded575b6aee33a989d08a8bce4b2))
* **carrel:** skip VMs with snapshots in machine_ca_backfill ([#495](https://github.com/NYCU-WinLab/carrel/issues/495)) ([59f4a63](https://github.com/NYCU-WinLab/carrel/commit/59f4a6334549d973c49335d4e6bebf8153047864))
* **carrel:** the GitLab workflow runs on a shell runner too ([#274](https://github.com/NYCU-WinLab/carrel/issues/274)) ([de674e6](https://github.com/NYCU-WinLab/carrel/commit/de674e6b1d33c2f7893cf31477cf5e54eeeda5bc))
* **config:** refuse keycloak realms that change under PathEscape ([#526](https://github.com/NYCU-WinLab/carrel/issues/526)) ([4a731f2](https://github.com/NYCU-WinLab/carrel/commit/4a731f2e57ea2aeeba9feee38bcc2ad234e3354a))
* **console:** check every noVNC module with an import map integrity ([#130](https://github.com/NYCU-WinLab/carrel/issues/130)) ([#147](https://github.com/NYCU-WinLab/carrel/issues/147)) ([0370638](https://github.com/NYCU-WinLab/carrel/commit/03706386b85018b7af9f71508a69eca695956a9b))
* **console:** host-only OAuth cookie, pinned CDN paths, one serial tab ([#122](https://github.com/NYCU-WinLab/carrel/issues/122)) ([#126](https://github.com/NYCU-WinLab/carrel/issues/126)) ([538817e](https://github.com/NYCU-WinLab/carrel/commit/538817ee8414d856ddf278b291be9db22430def7))
* **console:** ping the browser so a vanished tab frees the serial port ([#130](https://github.com/NYCU-WinLab/carrel/issues/130)) ([#136](https://github.com/NYCU-WinLab/carrel/issues/136)) ([1374604](https://github.com/NYCU-WinLab/carrel/commit/1374604074015a14c25d8a425c074b354d7c9b73))
* **contract:** one destructiveHint rule, drop unused visible list, refresh PLAN ([#451](https://github.com/NYCU-WinLab/carrel/issues/451)) ([4ebf354](https://github.com/NYCU-WinLab/carrel/commit/4ebf3545c1015fd08cd4c2f1eda0bfecc9273d37))
* **contract:** require tenant and owner when alias_confirmed is true ([#529](https://github.com/NYCU-WinLab/carrel/issues/529)) ([f6c703f](https://github.com/NYCU-WinLab/carrel/commit/f6c703f4aef6afae3a32f6ec2a7c4575edc1f8b7))
* **delegated:** void an ask whose grant moved or lost its route meanwhile ([#186](https://github.com/NYCU-WinLab/carrel/issues/186)) ([#197](https://github.com/NYCU-WinLab/carrel/issues/197)) ([ae15a4d](https://github.com/NYCU-WinLab/carrel/commit/ae15a4d3cd24f60abf89622c2dca726bd39c7118))
* **delete:** record the delete when the post-delete reconcile panics ([#331](https://github.com/NYCU-WinLab/carrel/issues/331)) ([b83b8ce](https://github.com/NYCU-WinLab/carrel/commit/b83b8ce14e4882aa14f4ccf2d4ed7e45dba06e05))
* **delete:** remove the machine record even when the reconcile after it fails ([#304](https://github.com/NYCU-WinLab/carrel/issues/304)) ([cb52f4a](https://github.com/NYCU-WinLab/carrel/commit/cb52f4a05a2bc2b800332880d37a6740501f8ed2))
* **delete:** tolerate only Failure panics in the post-delete reconcile ([#314](https://github.com/NYCU-WinLab/carrel/issues/314)) ([8aab176](https://github.com/NYCU-WinLab/carrel/commit/8aab176545d0a40418cc15d852d2d9fa5cc30c82))
* **deployd:** pin the releases directory, refuse link chains and hard links ([#33](https://github.com/NYCU-WinLab/carrel/issues/33)) ([#134](https://github.com/NYCU-WinLab/carrel/issues/134)) ([2aba29c](https://github.com/NYCU-WinLab/carrel/commit/2aba29c6ac8c9e3b85e5eaf2f8d46251fa62292e))
* **fn:** bound what a function instance can write to the host disk ([#237](https://github.com/NYCU-WinLab/carrel/issues/237)) ([3c3c6b6](https://github.com/NYCU-WinLab/carrel/commit/3c3c6b6893bdac57c47c19d7f89c580faeb8bc8f))
* **fn:** limit a function's bandwidth, packets and connections ([#238](https://github.com/NYCU-WinLab/carrel/issues/238)) ([9e1679e](https://github.com/NYCU-WinLab/carrel/commit/9e1679e53cd4dd0c920836fadd3901d0ba26f053))
* **fn:** one state per function, and no instance or slot left behind ([#231](https://github.com/NYCU-WinLab/carrel/issues/231)) ([5ea47b7](https://github.com/NYCU-WinLab/carrel/commit/5ea47b756b1bfd41ab424aabb75574a8602543c2))
* **fn:** put the rule tables back when something removes or changes them ([#235](https://github.com/NYCU-WinLab/carrel/issues/235)) ([0f86145](https://github.com/NYCU-WinLab/carrel/commit/0f86145a4e106091d67b6e78526606954f55624a))
* **fn:** serve the router only to loopback and the gateway ([#279](https://github.com/NYCU-WinLab/carrel/issues/279)) ([039e6f5](https://github.com/NYCU-WinLab/carrel/commit/039e6f52f337ede1b94019cfbd1b2cb93f43e839)), closes [#251](https://github.com/NYCU-WinLab/carrel/issues/251)
* **freeze:** follow-ups from the [#191](https://github.com/NYCU-WinLab/carrel/issues/191) review ([#192](https://github.com/NYCU-WinLab/carrel/issues/192)) ([#200](https://github.com/NYCU-WinLab/carrel/issues/200)) ([6df0193](https://github.com/NYCU-WinLab/carrel/commit/6df019388fd6274782239c0c350e1d2f2b4e324d))
* **freeze:** follow-ups from the [#218](https://github.com/NYCU-WinLab/carrel/issues/218) review ([#220](https://github.com/NYCU-WinLab/carrel/issues/220)) ([8285f9d](https://github.com/NYCU-WinLab/carrel/commit/8285f9d9323a35d52bfe194b0f9e577d38c86bf7))
* **freeze:** name the site in the freeze note ([#221](https://github.com/NYCU-WinLab/carrel/issues/221)) ([3bd80fd](https://github.com/NYCU-WinLab/carrel/commit/3bd80fdcc3ac3c6f0616fe440c1feae834197052))
* **freeze:** protect the backup after PBS verifies it ([#218](https://github.com/NYCU-WinLab/carrel/issues/218)) ([98cb91a](https://github.com/NYCU-WinLab/carrel/commit/98cb91a2a43ba8325c2b0468aa7fc022d144702b))
* **gateway:** answer known delegated names on the gateway ([#166](https://github.com/NYCU-WinLab/carrel/issues/166)) ([#176](https://github.com/NYCU-WinLab/carrel/issues/176)) ([abc9931](https://github.com/NYCU-WinLab/carrel/commit/abc993130f13f099ccbd44a1b825ad9a10c99f64))
* **gateway:** bound on-demand asks and answer removed names with 404 ([#166](https://github.com/NYCU-WinLab/carrel/issues/166)) ([#171](https://github.com/NYCU-WinLab/carrel/issues/171)) ([fb8b7a6](https://github.com/NYCU-WinLab/carrel/commit/fb8b7a654089c222f5a7b801dbbac1e8a3e03b3d))
* **gateway:** exact proxy check, probe outside the writer, strict SNI host ([#166](https://github.com/NYCU-WinLab/carrel/issues/166)) ([#198](https://github.com/NYCU-WinLab/carrel/issues/198)) ([307c7a2](https://github.com/NYCU-WinLab/carrel/commit/307c7a2ba1f79e016756ab969803482847769daa))
* **gateway:** keep /internal/* off the public gateway ([#285](https://github.com/NYCU-WinLab/carrel/issues/285)) ([0e184a4](https://github.com/NYCU-WinLab/carrel/commit/0e184a43de044947e03eb2e9c7a48bd78b98b956)), closes [#262](https://github.com/NYCU-WinLab/carrel/issues/262)
* **gateway:** leave a frozen machine's domains out of the gateway until the thaw ([#232](https://github.com/NYCU-WinLab/carrel/issues/232)) ([ddc47d1](https://github.com/NYCU-WinLab/carrel/commit/ddc47d1979f133ba32bcc1fb2ac3f37d14373a6e))
* harden vmids_present against migration race and malformed replies ([#324](https://github.com/NYCU-WinLab/carrel/issues/324)) ([efe383b](https://github.com/NYCU-WinLab/carrel/commit/efe383ba1c5cf6c6d544b0f95d1cd13728bd5ea6))
* **images:** a process group already gone does not hide the error ([#116](https://github.com/NYCU-WinLab/carrel/issues/116)) ([8de225a](https://github.com/NYCU-WinLab/carrel/commit/8de225a347ca604e54f8bbe73ac580397ccfa5ba))
* **images:** keep an image while a creation uses it; rate-limit checksums ([#123](https://github.com/NYCU-WinLab/carrel/issues/123)) ([#127](https://github.com/NYCU-WinLab/carrel/issues/127)) ([150f08d](https://github.com/NYCU-WinLab/carrel/commit/150f08ddad0b8b7b993261a11888e94ff530be7e))
* **install-control:** warn when a rollback cannot clear the jump generations ([#417](https://github.com/NYCU-WinLab/carrel/issues/417)) ([638dcd5](https://github.com/NYCU-WinLab/carrel/commit/638dcd5ffad631ead5e522e86b6f71c21ad84b8b))
* **install:** owed SDN applies, site address check, binary version check ([#132](https://github.com/NYCU-WinLab/carrel/issues/132)) ([f630e28](https://github.com/NYCU-WinLab/carrel/commit/f630e28bb3c698c33a788c135b4f9f8846daa89f))
* **jump:** do not resend above a held generation far above the clock ([#544](https://github.com/NYCU-WinLab/carrel/issues/544)) ([5cb6299](https://github.com/NYCU-WinLab/carrel/commit/5cb629954573fb97c6e50780565c91c184a88211)), closes [#432](https://github.com/NYCU-WinLab/carrel/issues/432)
* **jump:** do not wait for the jump host inside machine_access and ssh_key requests ([#366](https://github.com/NYCU-WinLab/carrel/issues/366)) ([c6fa84c](https://github.com/NYCU-WinLab/carrel/commit/c6fa84c10af090e892eac290432ec04262704ce6))
* **jump:** gate worker admission on Close, push jump state at Start ([#375](https://github.com/NYCU-WinLab/carrel/issues/375)) ([63d15d5](https://github.com/NYCU-WinLab/carrel/commit/63d15d56e499199e82247f6934273b0bf1179ab1))
* **jump:** keep jumpGen in range so a repaired sidecar recovers without restart ([#427](https://github.com/NYCU-WinLab/carrel/issues/427)) ([b9f7c6b](https://github.com/NYCU-WinLab/carrel/commit/b9f7c6b7912cd4cadbffebb2dc43ac9423b1e58a))
* **jump:** keep refusal-driven resends from moving the held damage bound ([#546](https://github.com/NYCU-WinLab/carrel/issues/546)) ([8f9f954](https://github.com/NYCU-WinLab/carrel/commit/8f9f95414f3c1c98533a6b6ce67f0b0cb688187d))
* **jump:** keep the clock fallback above the highest generation sent ([#435](https://github.com/NYCU-WinLab/carrel/issues/435)) ([eed868b](https://github.com/NYCU-WinLab/carrel/commit/eed868bc99746c6f1f0ed61ac563187ac5d6d370))
* **jump:** make the resend budget a hard deadline across both calls ([#428](https://github.com/NYCU-WinLab/carrel/issues/428)) ([fdfe572](https://github.com/NYCU-WinLab/carrel/commit/fdfe572c46fff6683c92ac67087e5e42ee21974c))
* **jump:** recover when the jump host holds a generation ahead of the clock ([#406](https://github.com/NYCU-WinLab/carrel/issues/406)) ([19e2ba3](https://github.com/NYCU-WinLab/carrel/commit/19e2ba3d6e42356071cf6a5166101e2cfd5a9916))
* **jump:** resend after a stale reconcile and validate the held generation ([#418](https://github.com/NYCU-WinLab/carrel/issues/418)) ([936d62f](https://github.com/NYCU-WinLab/carrel/commit/936d62f4eb522abcdd56bb1a9502ee64ebe4805a))
* **jump:** restart recovery and narrower sshd skip after [#376](https://github.com/NYCU-WinLab/carrel/issues/376) ([#390](https://github.com/NYCU-WinLab/carrel/issues/390)) ([058cc8b](https://github.com/NYCU-WinLab/carrel/commit/058cc8bd0282a73b9370d7a255ea9f5aa330f4c0))
* **jump:** retry the Start push with backoff until it succeeds once ([#400](https://github.com/NYCU-WinLab/carrel/issues/400)) ([e7bc4e1](https://github.com/NYCU-WinLab/carrel/commit/e7bc4e1b60928939261b4dafc335b5df1a6989a9))
* **jump:** send the reconcile jump push after releasing the writer ([#386](https://github.com/NYCU-WinLab/carrel/issues/386)) ([2471d2c](https://github.com/NYCU-WinLab/carrel/commit/2471d2ce536606ef67043fe451c99bd29a5a8cba))
* **jump:** serialize jump syncs so an older map cannot overwrite a newer one ([#363](https://github.com/NYCU-WinLab/carrel/issues/363)) ([6642d1d](https://github.com/NYCU-WinLab/carrel/commit/6642d1d9e6c421ded0a371f2be9d35d55908b0e6))
* **jump:** share the generation range, bound resends in time, test the cap ([#421](https://github.com/NYCU-WinLab/carrel/issues/421)) ([ad390e8](https://github.com/NYCU-WinLab/carrel/commit/ad390e8a481e086e67daf6de825742b52f81f292))
* **jump:** the jump host forwards the declared ports of machines without SSH ([#125](https://github.com/NYCU-WinLab/carrel/issues/125)) ([#149](https://github.com/NYCU-WinLab/carrel/issues/149)) ([fbe638a](https://github.com/NYCU-WinLab/carrel/commit/fbe638a3305ef71810504b260415d734ff600014))
* **jump:** tighten the generation guard in jump-sync.py ([#404](https://github.com/NYCU-WinLab/carrel/issues/404)) ([59a0b4d](https://github.com/NYCU-WinLab/carrel/commit/59a0b4de01c4d927b2c30aea7a577e2009a5f8e4))
* **jump:** treat an unusable jump acknowledgment as unconfirmed ([#415](https://github.com/NYCU-WinLab/carrel/issues/415)) ([7b999fe](https://github.com/NYCU-WinLab/carrel/commit/7b999fe89b48b8146b52a76a87a22735fda69a34))
* **jump:** use a shorter timeout for jump ops ([#384](https://github.com/NYCU-WinLab/carrel/issues/384)) ([9b18303](https://github.com/NYCU-WinLab/carrel/commit/9b183033021c3a5d4af8430f261e5275ca901ba2))
* **keycloak:** harden sub match, issuer binding and URL validation ([#520](https://github.com/NYCU-WinLab/carrel/issues/520)) ([6a5fd85](https://github.com/NYCU-WinLab/carrel/commit/6a5fd85a594146a884de1ed78faa6f411ed9a6a2))
* **lifecycle:** confirm a deleting record's VM is absent per VMID ([#307](https://github.com/NYCU-WinLab/carrel/issues/307)) ([f72c8b1](https://github.com/NYCU-WinLab/carrel/commit/f72c8b1eb6bd8053cf9e890ab03e0f2277fd6dd6))
* **lifecycle:** harden deleting-record sweep against other-node VMs and filtered inventory ([#303](https://github.com/NYCU-WinLab/carrel/issues/303)) ([a9eccee](https://github.com/NYCU-WinLab/carrel/commit/a9eccee647117f670be88e85bae1bd8c02485c81))
* log maintenance failures at INFO when the platform is shutting down ([#302](https://github.com/NYCU-WinLab/carrel/issues/302)) ([fa12a49](https://github.com/NYCU-WinLab/carrel/commit/fa12a49b91a10733a3b48beadaf47a7ad1605333))
* **machines:** a VM without SSH is ready only when its first port answers ([#125](https://github.com/NYCU-WinLab/carrel/issues/125)) ([#148](https://github.com/NYCU-WinLab/carrel/issues/148)) ([d228417](https://github.com/NYCU-WinLab/carrel/commit/d22841730e763408ba9dc91f3cc8a904e11f9b22))
* **machines:** Debian VMs take the mirror through cloud-init's apt config ([#140](https://github.com/NYCU-WinLab/carrel/issues/140)) ([c104359](https://github.com/NYCU-WinLab/carrel/commit/c104359bc8cd4ff4c98c90017ae7df1abb060473))
* **mcp:** list every toolset on /mcp by default ([#543](https://github.com/NYCU-WinLab/carrel/issues/543)) ([a5c9ff6](https://github.com/NYCU-WinLab/carrel/commit/a5c9ff6caf2b9011b0b3425d1260a5b59650492e))
* **mcp:** shorten server instructions under the 4,000 character client limit ([#450](https://github.com/NYCU-WinLab/carrel/issues/450)) ([69885ef](https://github.com/NYCU-WinLab/carrel/commit/69885efc8879c9ae3ea1a1e3ff13f0100af2bf79))
* **mcp:** validate every toolsets value, one resource at authorize, read-only instructions and no onboarding ([#462](https://github.com/NYCU-WinLab/carrel/issues/462)) ([c58dc71](https://github.com/NYCU-WinLab/carrel/commit/c58dc7158882e139f6a454729897e0df2c28604a))
* **netbox:** a token that cannot write tenants turns tenancy off for the pass ([#181](https://github.com/NYCU-WinLab/carrel/issues/181)) ([#207](https://github.com/NYCU-WinLab/carrel/issues/207)) ([15fa91a](https://github.com/NYCU-WinLab/carrel/commit/15fa91ad35feeb4cf3c4b283d8c81de01256534e))
* **netbox:** a tunnel with the operator's spokes is decommissioned, not deleted ([#201](https://github.com/NYCU-WinLab/carrel/issues/201)) ([#208](https://github.com/NYCU-WinLab/carrel/issues/208)) ([db7e19f](https://github.com/NYCU-WinLab/carrel/commit/db7e19ff755360a1e40e8482dbb214b6501a51ac))
* **netbox:** log sync error text and skip it on shutdown ([#356](https://github.com/NYCU-WinLab/carrel/issues/356)) ([b06ee1a](https://github.com/NYCU-WinLab/carrel/commit/b06ee1abc8fb110b00bd2ac7f41be81ae5555da2))
* **netbox:** put carrel tenants in a configured tenant group ([#212](https://github.com/NYCU-WinLab/carrel/issues/212)) ([64705fb](https://github.com/NYCU-WinLab/carrel/commit/64705fb2534290361a0495a1885e711a6d0c5042))
* **netbox:** resolve the owner by exact name; the owner belongs to the sync alone ([#144](https://github.com/NYCU-WinLab/carrel/issues/144)) ([d514b89](https://github.com/NYCU-WinLab/carrel/commit/d514b89e61103e03ad7fd9ede8a4d0b0d6384d14))
* **network:** jump host bootstrap on B09 ([#112](https://github.com/NYCU-WinLab/carrel/issues/112)) ([1328cb0](https://github.com/NYCU-WinLab/carrel/commit/1328cb034041a418af88c2e2b78c2df050a7e26c))
* **network:** keep tenant MTU paths working after a reboot ([#193](https://github.com/NYCU-WinLab/carrel/issues/193)) ([0a2028f](https://github.com/NYCU-WinLab/carrel/commit/0a2028f95e721b5725a017a03d00d13f7f7554b8))
* **network:** let tenants reach the lab host's public HTTPS again ([#163](https://github.com/NYCU-WinLab/carrel/issues/163)) ([a10a26a](https://github.com/NYCU-WinLab/carrel/commit/a10a26a8e79878c798a47e6a609f07aa10f7fad9))
* **network:** let the jump host resolve names through the infra resolver ([#111](https://github.com/NYCU-WinLab/carrel/issues/111)) ([eea2fc6](https://github.com/NYCU-WinLab/carrel/commit/eea2fc6eef58775f0a3b6efc17747b69c63e76dd))
* **network:** route the jump host's replies out the public address ([#113](https://github.com/NYCU-WinLab/carrel/issues/113)) ([ad69478](https://github.com/NYCU-WinLab/carrel/commit/ad69478325fd7ecc4b8f97554a70d8c90171af4c))
* **network:** validated public entries, one SDN reload per pass, firewall refresh ([#135](https://github.com/NYCU-WinLab/carrel/issues/135)) ([b0a5131](https://github.com/NYCU-WinLab/carrel/commit/b0a513129d31fceb1c46c41f94eb9ef15883f9fc))
* **network:** virtual addresses move between nodes ([#102](https://github.com/NYCU-WinLab/carrel/issues/102)) ([f7158cf](https://github.com/NYCU-WinLab/carrel/commit/f7158cffd7aabe73c3412908a1416b27843ff675))
* **node-agent:** deactivate guest VGs on the nbd device in ca_backfill ([#482](https://github.com/NYCU-WinLab/carrel/issues/482)) ([fcb88cb](https://github.com/NYCU-WinLab/carrel/commit/fcb88cb5a7def16f3a89363587d18c500c0ce1d4))
* **node-agent:** do not disconnect nbd under a live mount after a failed umount ([#498](https://github.com/NYCU-WinLab/carrel/issues/498)) ([616b293](https://github.com/NYCU-WinLab/carrel/commit/616b293705cea5913523b25df7a7cac09612bacb))
* **node-agent:** install IPv6 unreachable default and recheck handshake before route delete ([#347](https://github.com/NYCU-WinLab/carrel/issues/347)) ([6696813](https://github.com/NYCU-WinLab/carrel/commit/6696813aa88b63ec11e7913316e87071fc40980e))
* **node-agent:** keep a container's MTU inside the guest, and learn guest IPv6 addresses on every node (RFC 9131) ([#349](https://github.com/NYCU-WinLab/carrel/issues/349)) ([cbbb204](https://github.com/NYCU-WinLab/carrel/commit/cbbb204e89b358453f9e5d320d74c65ad7c9ceec))
* **node-agent:** keep the IPv6 tunnel across ifreload and fit guests to its MTU ([#348](https://github.com/NYCU-WinLab/carrel/issues/348)) ([ec8e65f](https://github.com/NYCU-WinLab/carrel/commit/ec8e65fa3802641c175539b27cdd44bc994db0e2))
* **node-agent:** remove nft sets proxmox-firewall leaves after a guest leaves a node ([#423](https://github.com/NYCU-WinLab/carrel/issues/423)) ([f51a83f](https://github.com/NYCU-WinLab/carrel/commit/f51a83f8545344707404c2b7c20b5e7062139877))
* **node-agent:** validate nd.nft on a staged path before replacing the boot file ([#416](https://github.com/NYCU-WinLab/carrel/issues/416)) ([b3198cc](https://github.com/NYCU-WinLab/carrel/commit/b3198ccca0fcb0506368e14fbad0c4dbe6e998e5))
* **node-agent:** verify the mounted filesystem is the root before ca_backfill writes ([#486](https://github.com/NYCU-WinLab/carrel/issues/486)) ([a5a253d](https://github.com/NYCU-WinLab/carrel/commit/a5a253d98019fec0d474023284cd16a1fff71d8c))
* **node-agent:** write every byte in guest_write before renaming ([#494](https://github.com/NYCU-WinLab/carrel/issues/494)) ([31553a9](https://github.com/NYCU-WinLab/carrel/commit/31553a9d5ad541c3a4057b9ed8dde1196ca1d201))
* **node-agent:** write the principals file first and the sshd drop-in last in ca_backfill ([#492](https://github.com/NYCU-WinLab/carrel/issues/492)) ([be50479](https://github.com/NYCU-WinLab/carrel/commit/be504798cacc6e9f683898b6e0eab38223437627))
* **nodes:** no node alias in member errors; stable request ids; name check ([#45](https://github.com/NYCU-WinLab/carrel/issues/45)) ([#129](https://github.com/NYCU-WinLab/carrel/issues/129)) ([634e0fe](https://github.com/NYCU-WinLab/carrel/commit/634e0fe8a441e2eb8f07713ced15f051231c4018))
* **origin:** back off after a failed origin certificate issuance ([#51](https://github.com/NYCU-WinLab/carrel/issues/51)) ([#133](https://github.com/NYCU-WinLab/carrel/issues/133)) ([a9bcf24](https://github.com/NYCU-WinLab/carrel/commit/a9bcf241e01624ebe66cbd671c529ab8bd12df3e))
* **output:** name quota, capacity and deployment results in a stable order ([#74](https://github.com/NYCU-WinLab/carrel/issues/74)) ([2181f8c](https://github.com/NYCU-WinLab/carrel/commit/2181f8c292d6cf933d150971d8e957797f55c794))
* **public-ip:** old exit node drops its addresses; unowned NetBox objects are not free ([#179](https://github.com/NYCU-WinLab/carrel/issues/179), [#180](https://github.com/NYCU-WinLab/carrel/issues/180)) ([#204](https://github.com/NYCU-WinLab/carrel/issues/204)) ([22d279b](https://github.com/NYCU-WinLab/carrel/commit/22d279b447d2496c4b33675a8b99056017d9c93d))
* **quota:** allow requests that add nothing while over a limit ([#351](https://github.com/NYCU-WinLab/carrel/issues/351)) ([bec21b5](https://github.com/NYCU-WinLab/carrel/commit/bec21b5ea0c326d3a8f771e6b0d6ad68cf6297c2))
* **reconcile:** remove deleting machine records whose VM is gone ([#296](https://github.com/NYCU-WinLab/carrel/issues/296)) ([fcc4010](https://github.com/NYCU-WinLab/carrel/commit/fcc40109565fab32b317d44c31212c9fe52dbe49))
* remove tenant bandwidth limits ([#257](https://github.com/NYCU-WinLab/carrel/issues/257)) ([a6e17ce](https://github.com/NYCU-WinLab/carrel/commit/a6e17ceef8b1776ea101e779dc2bb4b74f79969d))
* report image import where the site has a fetcher; no SSH fields on Talos VMs ([#131](https://github.com/NYCU-WinLab/carrel/issues/131)) ([2db4cf2](https://github.com/NYCU-WinLab/carrel/commit/2db4cf2879e7ba7ce0186fe07556be331585dd4a))
* report unreadable certificates as a Failure ([#318](https://github.com/NYCU-WinLab/carrel/issues/318)) ([46eed69](https://github.com/NYCU-WinLab/carrel/commit/46eed69644fbdba4860d447f419e0e60f285165c))
* **store:** report Store.Rows read failures as backend_unavailable ([#352](https://github.com/NYCU-WinLab/carrel/issues/352)) ([c67ae41](https://github.com/NYCU-WinLab/carrel/commit/c67ae4127049855e5c52e32c3d5fe89a3ca8dfb9))
* **test:** wait for the guest goroutine before the store closes ([#542](https://github.com/NYCU-WinLab/carrel/issues/542)) ([79bfb14](https://github.com/NYCU-WinLab/carrel/commit/79bfb1490f8ef5c7d93a5ce5aec7989436ad38db))
* **thaw:** give a restored VM its balloon device back ([#317](https://github.com/NYCU-WinLab/carrel/issues/317)) ([4af763c](https://github.com/NYCU-WinLab/carrel/commit/4af763c8cc2a5db5cd37a9905df0ce292f4772af))


### Performance

* **jump:** run jump-cert.py only for user ca ([#368](https://github.com/NYCU-WinLab/carrel/issues/368)) ([b71deca](https://github.com/NYCU-WinLab/carrel/commit/b71deca92804b5309da11624a253f1499a36c4e9))

## Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Every entry above this line is generated by [Release Please](https://github.com/googleapis/release-please) from the Conventional Commit titles merged into `main`, so editing one by hand only lasts until the next release pull request.
