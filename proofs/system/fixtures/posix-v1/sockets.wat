;; proves AF_UNIX stream sockets, AF_INET loopback TCP + ephemeral port, UDP datagrams, and ECONNREFUSED
(module
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $fd_close (param i32) (result i32)))
  (import "wasi_ext" "sock_open" (func $sock_open (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "sock_bind" (func $sock_bind (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "sock_listen" (func $sock_listen (param i32 i32) (result i32)))
  (import "wasi_ext" "sock_connect" (func $sock_connect (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "sock_accept" (func $now_sock_accept (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "sock_send" (func $sock_send (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "sock_recv" (func $sock_recv (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "sock_name" (func $sock_name (param i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "sock_shutdown" (func $sock_shutdown (param i32 i32) (result i32)))
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 2)
  ;; Strings
  (data (i32.const 100) "/tmp/demo.sock") ;; len 14
  (data (i32.const 120) "/tmp/none.sock") ;; len 14
  (data (i32.const 140) "127.0.0.1:0")    ;; len 11
  (data (i32.const 160) "HELLO_UNIX")     ;; len 10
  (data (i32.const 180) "PING_TCP")       ;; len 8
  (data (i32.const 200) "UDP_MSG")        ;; len 7
  (data (i32.const 220) "OK\n")          ;; len 3

  (func $print (param $ptr i32) (param $len i32)
    (i32.store (i32.const 0) (local.get $ptr))
    (i32.store (i32.const 4) (local.get $len))
    (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
  )

  (func (export "_start")
    (local $srv i32) (local $cli i32) (local $acc i32) (local $pid i32)
    (local $rc i32) (local $u1 i32) (local $u2 i32) (local $alen i32)

    ;; 1. Rejected path: connect to unbound unix socket -> ECONNREFUSED (14)
    (if (call $sock_open (i32.const 1) (i32.const 1) (i32.const 300)) (then (call $exit (i32.const 10))))
    (local.set $cli (i32.load (i32.const 300)))
    (local.set $rc (call $sock_connect (local.get $cli) (i32.const 120) (i32.const 14)))
    (if (i32.ne (local.get $rc) (i32.const 14)) (then (call $exit (i32.const 11))))
    (drop (call $fd_close (local.get $cli)))

    ;; 2. AF_UNIX stream across fork()
    (if (call $sock_open (i32.const 1) (i32.const 1) (i32.const 300)) (then (call $exit (i32.const 12))))
    (local.set $srv (i32.load (i32.const 300)))
    (if (call $sock_bind (local.get $srv) (i32.const 100) (i32.const 14)) (then (call $exit (i32.const 13))))
    (if (call $sock_listen (local.get $srv) (i32.const 4)) (then (call $exit (i32.const 14))))

    (if (call $fork (i32.const 0) (i32.const 304)) (then (call $exit (i32.const 15))))
    (local.set $pid (i32.load (i32.const 304)))
    (if (i32.eqz (local.get $pid))
      (then
        ;; Child connects and sends "HELLO_UNIX"
        (drop (call $fd_close (local.get $srv)))
        (if (call $sock_open (i32.const 1) (i32.const 1) (i32.const 308)) (then (call $exit (i32.const 20))))
        (local.set $cli (i32.load (i32.const 308)))
        (if (call $sock_connect (local.get $cli) (i32.const 100) (i32.const 14)) (then (call $exit (i32.const 21))))
        (if (call $sock_send (local.get $cli) (i32.const 160) (i32.const 10) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 312))
          (then (call $exit (i32.const 22))))
        (if (call $sock_shutdown (local.get $cli) (i32.const 2)) (then (call $exit (i32.const 23))))
        (drop (call $fd_close (local.get $cli)))
        (call $exit (i32.const 0))
      )
    )
    ;; Parent accepts and reads
    (if (call $sock_accept (local.get $srv) (i32.const 316)) (then (call $exit (i32.const 16))))
    (local.set $acc (i32.load (i32.const 316)))
    (if (call $sock_recv (local.get $acc) (i32.const 500) (i32.const 32) (i32.const 0) (i32.const 600) (i32.const 64) (i32.const 320))
      (then (call $exit (i32.const 17))))
    (call $print (i32.const 500) (i32.load (i32.const 320)))
    (drop (call $fd_close (local.get $acc)))
    (drop (call $fd_close (local.get $srv)))
    (if (call $waitpid (local.get $pid) (i32.const 340) (i32.const 0)) (then (call $exit (i32.const 18))))

    ;; 3. AF_INET loopback TCP with ephemeral port 127.0.0.1:0 + sock_name
    (if (call $sock_open (i32.const 2) (i32.const 1) (i32.const 300)) (then (call $exit (i32.const 30))))
    (local.set $srv (i32.load (i32.const 300)))
    (if (call $sock_bind (local.get $srv) (i32.const 140) (i32.const 11)) (then (call $exit (i32.const 31))))
    (if (call $sock_listen (local.get $srv) (i32.const 4)) (then (call $exit (i32.const 32))))
    (if (call $sock_name (local.get $srv) (i32.const 0) (i32.const 700) (i32.const 64) (i32.const 344))
      (then (call $exit (i32.const 33))))
    (local.set $alen (i32.load (i32.const 344)))
    (if (call $sock_open (i32.const 2) (i32.const 1) (i32.const 308)) (then (call $exit (i32.const 34))))
    (local.set $cli (i32.load (i32.const 308)))
    (if (call $sock_connect (local.get $cli) (i32.const 700) (local.get $alen)) (then (call $exit (i32.const 35))))
    (if (call $sock_accept (local.get $srv) (i32.const 316)) (then (call $exit (i32.const 36))))
    (local.set $acc (i32.load (i32.const 316)))
    (if (call $sock_send (local.get $cli) (i32.const 180) (i32.const 8) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 312))
      (then (call $exit (i32.const 37))))
    (if (call $sock_recv (local.get $acc) (i32.const 500) (i32.const 32) (i32.const 0) (i32.const 600) (i32.const 64) (i32.const 320))
      (then (call $exit (i32.const 38))))
    (call $print (i32.const 500) (i32.load (i32.const 320)))
    (drop (call $fd_close (local.get $acc)))
    (drop (call $fd_close (local.get $cli)))
    (drop (call $fd_close (local.get $srv)))

    ;; 4. AF_INET UDP datagrams
    (if (call $sock_open (i32.const 2) (i32.const 2) (i32.const 300)) (then (call $exit (i32.const 40))))
    (local.set $u1 (i32.load (i32.const 300)))
    (if (call $sock_bind (local.get $u1) (i32.const 140) (i32.const 11)) (then (call $exit (i32.const 41))))
    (if (call $sock_name (local.get $u1) (i32.const 0) (i32.const 700) (i32.const 64) (i32.const 344))
      (then (call $exit (i32.const 42))))
    (local.set $alen (i32.load (i32.const 344)))
    (if (call $sock_open (i32.const 2) (i32.const 2) (i32.const 308)) (then (call $exit (i32.const 43))))
    (local.set $u2 (i32.load (i32.const 308)))
    (if (call $sock_send (local.get $u2) (i32.const 200) (i32.const 7) (i32.const 0) (i32.const 700) (local.get $alen) (i32.const 312))
      (then (call $exit (i32.const 44))))
    (if (call $sock_recv (local.get $u1) (i32.const 500) (i32.const 32) (i32.const 0) (i32.const 600) (i32.const 64) (i32.const 320))
      (then (call $exit (i32.const 45))))
    (call $print (i32.const 500) (i32.load (i32.const 320)))
    (call $print (i32.const 220) (i32.const 3))
    (drop (call $fd_close (local.get $u1)))
    (drop (call $fd_close (local.get $u2)))
  )
  ;; With 0 for the flags that these calls also take
  (func $sock_accept (param i32 i32) (result i32) (call $now_sock_accept (local.get 0) (local.get 1) (i32.const 0))))
