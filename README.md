# ESP32-S3 VMess 透明代理

ESP32-S3 连接上游 Wi-Fi，同时开一个热点。连上热点的设备不用配置代理：外网 IPv4 TCP 经 VMess（AES-128-GCM）转发，热点上的 DNS 查询也走这条隧道。管理页面是 http://192.168.4.1 ，没有登录密码。

`firmware/psram-2m-perf/` 已经写进一块 ESP32-S3（QFN56，版本 v0.2，MAC `1c:29:04:cc:4c:20`）。这块板是 4 MB Flash、2 MB 四线 PSRAM（AP_3v3）。N16R8 那种 16 MB Flash、8 MB 八线 PSRAM 不要刷这个包。

## 烧录

Flash 4 MB，DIO，80 MHz。下面的命令只写引导程序、分区表和应用程序，不碰 `0x9000` 的 NVS，已经保存的 Wi-Fi 和节点还在。

| 目录 | 用在什么板上 |
| --- | --- |
| `firmware/psram-2m-perf/` | 4 MB Flash + 2 MB 四线 PSRAM。当前这块板用的就是它 |
| `firmware/psram-2m/` | 同一类板，窗口和缓冲仍按无 PSRAM 的尺寸 |
| `firmware/no-psram/` | 没有 PSRAM 的 ESP32-S3 |

```sh
esptool.py --chip esp32s3 -p /dev/ttyACM0 -b 460800 \
  write_flash --flash_mode dio --flash_freq 80m --flash_size 4MB \
  0x0 firmware/psram-2m-perf/bootloader.bin \
  0x8000 firmware/psram-2m-perf/partition-table.bin \
  0x10000 firmware/psram-2m-perf/esp32_transparent_proxy.bin
```

串口名按自己的系统改。写完按一下 RESET。

有的内核认不出 ESP32-S3 自带的 USB-Serial/JTAG，esptool 拉 RTS 会失败，芯片进不了下载模式。这时按住 BOOT，点一下 RESET，松开 BOOT，然后加上 `--before no_reset --after no_reset`。这种写法结束后芯片还停在下载模式，要再按一次 RESET 才会启动。

## 使用

热点名是 `ESP32-Proxy-` 后面跟 8 个字符，出厂没有密码。手机连上后打开 http://192.168.4.1 ，填写上游 Wi-Fi 和 VMess 节点。传输选 `tcp` 或 `ws`，不支持 `wss://` 和 TLS。也可以把 `vmess://` 链接贴进去，核对地址、端口、UUID 后再保存。保存后设备重启；改了热点名称或密码的话，手机要重连。

上游 Wi-Fi 密码和 UUID 留空表示沿用原来的值。页面是明文 HTTP，而且不验证访问者。热点没设密码时，连上热点的人都能改配置。管理请求只接受 Host 为 `192.168.4.1`。

短按 BOOT 在代理和直连之间切换，每次开机都是代理。直连时新建的外网连接直接 NAT 出去。长按 BOOT 约 10 秒会清掉 NVS 里的配置并重启。上电期间按住的 BOOT 不算长按，那个引脚同时用来进下载模式。

## 编译

ESP-IDF v5.4.2。

```sh
. /path/to/esp-idf/export.sh
./scripts/build-profile.sh hardware-psram-2m-perf
```

`hardware-psram-2m` 和 `hardware-no-psram` 用同一条命令，把名字换掉。编译结果在 `build-profiles/<名字>/`，不在仓库里。Wi-Fi 和 lwIP 的缓冲留在片内 RAM。

性能版相对无 PSRAM 配置的差别：共享线程一次处理 8192 字节（原来 1024），帧池预算 256 KB、大帧槽 12 个（原来约 44 KB、2 个），TCP 窗口 5760、发送缓冲 11520（原来 2880 / 5760）。连接数仍是 12，MSS 仍是 1440。窗口加一倍，受窗口限制时的吞吐大约也加一倍。按 `窗口 × 8 / 往返时间` 估算，往返 80 ms 时单方向大约从 0.29 Mbps 到 0.58 Mbps，往返 20 ms 时大约从 1.2 Mbps 到 2.3 Mbps。这是窗口算出来的，不是在这块板上跑 iperf 的结果。延迟很短时，上限会先碰到 Wi-Fi 和加密，而不是窗口。

## 限制

只处理 IPv4。代理的是 TCP；DNS 在代理模式下走隧道，NTP 可以直接出去。同时最多 12 条代理连接。VMess 每个方向的分块计数用完后会断开，长连接要应用自己重连。没有 WSS，也没有 OTA 双分区。

QEMU 和 esp-emu 的测试脚本是 `tests/run_qemu_suite.py`、`tests/run_wifi_suite.py`。当时的记录在 `docs/`，那些数字属于对应的那次构建。
