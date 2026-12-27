use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

use quickshare_rs::mdns::DeviceType;
use quickshare_rs::session::{
    run_inbound_session, run_outbound_session, OutboundPayload, SessionConfig,
};

#[tokio::test]
async fn e2e_file_transfer_with_bwu_p2p_upgrade() {
    let tmp_dir = std::env::temp_dir().join("quickshare_rs_e2e_file");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let src_file = tmp_dir.join("payload_sample.bin");
    let mut raw_data = vec![0u8; 1_200_000];
    for (i, b) in raw_data.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    std::fs::write(&src_file, &raw_data).unwrap();
    let expected_sha = Sha256::digest(&raw_data);

    let out_dir = tmp_dir.join("received");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let recv_cfg = SessionConfig {
        device_name: "Receiver-Test".into(),
        device_type: DeviceType::Laptop,
        prefer_p2p: true,
        os_wifi_connect: false,
        direct_ap: None,
        lazy_p2p_ap: false,
    };
    let send_cfg = SessionConfig {
        device_name: "Sender-Test".into(),
        device_type: DeviceType::Phone,
        prefer_p2p: true,
        os_wifi_connect: false,
        direct_ap: None,
        lazy_p2p_ap: false,
    };

    let p2p_upgrade_bind = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    let out_dir_clone = out_dir.clone();
    let recv_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        run_inbound_session(stream, &out_dir_clone, &recv_cfg, p2p_upgrade_bind, |_, _, _| true)
            .await
            .unwrap()
    });

    let sent = run_outbound_session(
        addr,
        OutboundPayload::Files(vec![src_file.clone()]),
        &send_cfg,
    )
    .await
    .unwrap();
    let recvd = recv_task.await.unwrap();

    assert_eq!(sent.pin_code, recvd.pin_code);
    assert!(sent.upgraded_to_p2p);
    assert!(recvd.upgraded_to_p2p);
    assert_eq!(recvd.files.len(), 1);
    let saved_bytes = std::fs::read(&recvd.files[0]).unwrap();
    assert_eq!(Sha256::digest(&saved_bytes), expected_sha);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn e2e_text_transfer_no_account() {
    let tmp_dir = std::env::temp_dir().join("quickshare_rs_e2e_text");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let cfg = SessionConfig {
        prefer_p2p: false,
        ..Default::default()
    };
    let recv_cfg = cfg.clone();
    let out_dir = tmp_dir.clone();

    let recv_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        run_inbound_session(stream, &out_dir, &recv_cfg, None, |_, _, _| true)
            .await
            .unwrap()
    });

    let secret_msg = "https://example.com/neon-p2p-share?token=ok";
    let sent = run_outbound_session(addr, OutboundPayload::Text(secret_msg.into()), &cfg)
        .await
        .unwrap();
    let recvd = recv_task.await.unwrap();

    assert_eq!(sent.pin_code, recvd.pin_code);
    assert_eq!(recvd.texts, vec![secret_msg.to_string()]);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn e2e_outbound_handles_paired_key_result_before_encryption() {
    use prost::Message;
    use quickshare_rs::crypto::Ukey2ServerHandshake;
    use quickshare_rs::proto::offline::{
        ConnectionResponseFrame, OfflineFrame, OfflineFrameType, OfflineV1Frame, OfflineVersion,
        PacketType, PayloadChunk, PayloadHeader, PayloadTransferFrame, PayloadType, ResponseStatus,
        CHUNK_FLAG_LAST,
    };
    use quickshare_rs::proto::sharing::{
        PairedKeyEncryptionFrame, PairedKeyResultFrame, PairedKeyResultStatus,
        SharingConnectionResponseFrame, SharingFrame, SharingFrameType, SharingResponseStatus,
        SharingV1Frame, SharingVersion,
    };
    use quickshare_rs::session::{read_frame, write_frame};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _req = read_frame(&mut stream).await.unwrap();
        let client_init = read_frame(&mut stream).await.unwrap();
        let (hs, server_init) = Ukey2ServerHandshake::accept_client_init(&client_init).unwrap();
        write_frame(&mut stream, &server_init).await.unwrap();
        let client_finish = read_frame(&mut stream).await.unwrap();
        let mut ch = hs.finish(&client_finish).unwrap();

        let _peer_resp = read_frame(&mut stream).await.unwrap();
        let resp = OfflineFrame {
            version: Some(OfflineVersion::V1 as i32),
            v1: Some(OfflineV1Frame {
                r#type: Some(OfflineFrameType::ConnectionResponse as i32),
                connection_response: Some(ConnectionResponseFrame {
                    status: Some(0),
                    response: Some(ResponseStatus::Accept as i32),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        write_frame(&mut stream, &resp.encode_to_vec()).await.unwrap();

        // Read client's PairedKeyEncryption
        let raw_pke = read_frame(&mut stream).await.unwrap();
        let _ = ch.decrypt_frame(&raw_pke).unwrap();
        let raw_pke_last = read_frame(&mut stream).await.unwrap();
        let _ = ch.decrypt_frame(&raw_pke_last).unwrap();

        // Send PairedKeyResult FIRST (before PairedKeyEncryption)
        let send_sharing = |ch: &mut quickshare_rs::crypto::SecureChannel, sf: SharingFrame, pid: i64| {
            let data = sf.encode_to_vec();
            let hdr = PayloadHeader {
                id: Some(pid),
                r#type: Some(PayloadType::Bytes as i32),
                total_size: Some(data.len() as i64),
                ..Default::default()
            };
            let f1 = OfflineFrame {
                version: Some(OfflineVersion::V1 as i32),
                v1: Some(OfflineV1Frame {
                    r#type: Some(OfflineFrameType::PayloadTransfer as i32),
                    payload_transfer: Some(PayloadTransferFrame {
                        packet_type: Some(PacketType::Data as i32),
                        payload_header: Some(hdr.clone()),
                        payload_chunk: Some(PayloadChunk {
                            flags: Some(0),
                            offset: Some(0),
                            body: Some(data),
                            index: None,
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            };
            let f2 = OfflineFrame {
                version: Some(OfflineVersion::V1 as i32),
                v1: Some(OfflineV1Frame {
                    r#type: Some(OfflineFrameType::PayloadTransfer as i32),
                    payload_transfer: Some(PayloadTransferFrame {
                        packet_type: Some(PacketType::Data as i32),
                        payload_header: Some(hdr),
                        payload_chunk: Some(PayloadChunk {
                            flags: Some(CHUNK_FLAG_LAST),
                            offset: Some(0),
                            body: Some(Vec::new()),
                            index: None,
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            };
            (ch.encrypt_frame(&f1).unwrap(), ch.encrypt_frame(&f2).unwrap())
        };

        let pkr = SharingFrame {
            version: Some(SharingVersion::V1 as i32),
            v1: Some(SharingV1Frame {
                r#type: Some(SharingFrameType::PairedKeyResult as i32),
                paired_key_result: Some(PairedKeyResultFrame {
                    status: Some(PairedKeyResultStatus::Unable as i32),
                    os_type: None,
                }),
                ..Default::default()
            }),
        };
        let (a, b) = send_sharing(&mut ch, pkr, 101);
        write_frame(&mut stream, &a).await.unwrap();
        write_frame(&mut stream, &b).await.unwrap();

        // Now send PairedKeyEncryption SECOND
        let pke = SharingFrame {
            version: Some(SharingVersion::V1 as i32),
            v1: Some(SharingV1Frame {
                r#type: Some(SharingFrameType::PairedKeyEncryption as i32),
                paired_key_encryption: Some(PairedKeyEncryptionFrame {
                    signed_data: Some(vec![1; 72]),
                    secret_id_hash: Some(vec![2; 6]),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        let (c, d) = send_sharing(&mut ch, pke, 102);
        write_frame(&mut stream, &c).await.unwrap();
        write_frame(&mut stream, &d).await.unwrap();

        // Client MUST reply PairedKeyResult before sending IntroductionFrame
        let raw1 = read_frame(&mut stream).await.unwrap();
        let dec1 = ch.decrypt_frame(&raw1).unwrap();
        let raw1_last = read_frame(&mut stream).await.unwrap(); // LAST_CHUNK
        let _ = ch.decrypt_frame(&raw1_last).unwrap();
        let pid1 = dec1.v1.unwrap().payload_transfer.unwrap().payload_chunk.unwrap().body.unwrap();
        let sf1 = SharingFrame::decode(pid1.as_slice()).unwrap();
        assert_eq!(sf1.v1.unwrap().r#type, Some(SharingFrameType::PairedKeyResult as i32));

        // Next comes IntroductionFrame
        let raw2 = read_frame(&mut stream).await.unwrap();
        let dec2 = ch.decrypt_frame(&raw2).unwrap();
        let raw2_last = read_frame(&mut stream).await.unwrap(); // LAST_CHUNK
        let _ = ch.decrypt_frame(&raw2_last).unwrap();
        let pid2 = dec2.v1.unwrap().payload_transfer.unwrap().payload_chunk.unwrap().body.unwrap();
        let sf2 = SharingFrame::decode(pid2.as_slice()).unwrap();
        assert_eq!(sf2.v1.unwrap().r#type, Some(SharingFrameType::Introduction as i32));

        // Accept and read text payload
        let acc = SharingFrame {
            version: Some(SharingVersion::V1 as i32),
            v1: Some(SharingV1Frame {
                r#type: Some(SharingFrameType::Response as i32),
                connection_response: Some(SharingConnectionResponseFrame {
                    status: Some(SharingResponseStatus::Accept as i32),
                }),
                ..Default::default()
            }),
        };
        let (e, f) = send_sharing(&mut ch, acc, 103);
        write_frame(&mut stream, &e).await.unwrap();
        write_frame(&mut stream, &f).await.unwrap();

        let txt1_raw = read_frame(&mut stream).await.unwrap();
        let txt1 = ch.decrypt_frame(&txt1_raw).unwrap();
        let _txt2 = read_frame(&mut stream).await.unwrap();

        let txt_hdr = txt1.v1.unwrap().payload_transfer.unwrap().payload_header.unwrap();
        let ack_frame = OfflineFrame {
            version: Some(OfflineVersion::V1 as i32),
            v1: Some(OfflineV1Frame {
                r#type: Some(OfflineFrameType::PayloadTransfer as i32),
                payload_transfer: Some(PayloadTransferFrame {
                    packet_type: Some(PacketType::Control as i32),
                    payload_header: Some(txt_hdr),
                    payload_chunk: None,
                    control_message: Some(quickshare_rs::proto::offline::ControlMessage {
                        event: Some(quickshare_rs::proto::offline::ControlEventType::PayloadReceivedAck as i32),
                        offset: Some(2),
                    }),
                }),
                ..Default::default()
            }),
        };
        write_frame(&mut stream, &ch.encrypt_frame(&ack_frame).unwrap()).await.unwrap();
        let disc = OfflineFrame {
            version: Some(OfflineVersion::V1 as i32),
            v1: Some(OfflineV1Frame {
                r#type: Some(OfflineFrameType::Disconnection as i32),
                disconnection: Some(quickshare_rs::proto::offline::DisconnectionFrame {
                    request_safe_to_disconnect: Some(true),
                    ack_safe_to_disconnect: Some(false),
                }),
                ..Default::default()
            }),
        };
        write_frame(&mut stream, &ch.encrypt_frame(&disc).unwrap()).await.unwrap();
    });

    let cfg = SessionConfig {
        prefer_p2p: false,
        ..Default::default()
    };
    let sent = run_outbound_session(addr, OutboundPayload::Text("ok".into()), &cfg)
        .await
        .unwrap();
    assert_eq!(sent.bytes_sent, 2);
    server_task.await.unwrap();
}

#[tokio::test]
async fn e2e_outbound_succeeds_without_payload_ack() {
    use prost::Message;
    use quickshare_rs::crypto::Ukey2ServerHandshake;
    use quickshare_rs::proto::offline::{
        ConnectionResponseFrame, OfflineFrame, OfflineFrameType, OfflineV1Frame, OfflineVersion,
        PacketType, PayloadChunk, PayloadHeader, PayloadTransferFrame, PayloadType, ResponseStatus,
        CHUNK_FLAG_LAST,
    };
    use quickshare_rs::proto::sharing::{
        PairedKeyEncryptionFrame, PairedKeyResultFrame, PairedKeyResultStatus,
        SharingConnectionResponseFrame, SharingFrame, SharingFrameType, SharingResponseStatus,
        SharingV1Frame, SharingVersion,
    };
    use quickshare_rs::session::{read_frame, write_frame};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _req = read_frame(&mut stream).await.unwrap();
        let client_init = read_frame(&mut stream).await.unwrap();
        let (hs, server_init) = Ukey2ServerHandshake::accept_client_init(&client_init).unwrap();
        write_frame(&mut stream, &server_init).await.unwrap();
        let client_finish = read_frame(&mut stream).await.unwrap();
        let mut ch = hs.finish(&client_finish).unwrap();

        let _peer_resp = read_frame(&mut stream).await.unwrap();
        let resp = OfflineFrame {
            version: Some(OfflineVersion::V1 as i32),
            v1: Some(OfflineV1Frame {
                r#type: Some(OfflineFrameType::ConnectionResponse as i32),
                connection_response: Some(ConnectionResponseFrame {
                    status: Some(0),
                    response: Some(ResponseStatus::Accept as i32),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        write_frame(&mut stream, &resp.encode_to_vec()).await.unwrap();

        let _raw_pke = read_frame(&mut stream).await.unwrap();
        let _raw_pke_last = read_frame(&mut stream).await.unwrap();

        let send_sharing = |ch: &mut quickshare_rs::crypto::SecureChannel, sf: SharingFrame, pid: i64| {
            let bytes = sf.encode_to_vec();
            let hdr = PayloadHeader {
                id: Some(pid),
                r#type: Some(PayloadType::Bytes as i32),
                total_size: Some(bytes.len() as i64),
                is_sensitive: Some(false),
                ..Default::default()
            };
            let f1 = OfflineFrame {
                version: Some(OfflineVersion::V1 as i32),
                v1: Some(OfflineV1Frame {
                    r#type: Some(OfflineFrameType::PayloadTransfer as i32),
                    payload_transfer: Some(PayloadTransferFrame {
                        packet_type: Some(PacketType::Data as i32),
                        payload_header: Some(hdr.clone()),
                        payload_chunk: Some(PayloadChunk {
                            flags: Some(0),
                            offset: Some(0),
                            body: Some(bytes),
                            index: None,
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            };
            let f2 = OfflineFrame {
                version: Some(OfflineVersion::V1 as i32),
                v1: Some(OfflineV1Frame {
                    r#type: Some(OfflineFrameType::PayloadTransfer as i32),
                    payload_transfer: Some(PayloadTransferFrame {
                        packet_type: Some(PacketType::Data as i32),
                        payload_header: Some(hdr),
                        payload_chunk: Some(PayloadChunk {
                            flags: Some(CHUNK_FLAG_LAST),
                            offset: Some(0),
                            body: Some(Vec::new()),
                            index: None,
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            };
            (ch.encrypt_frame(&f1).unwrap(), ch.encrypt_frame(&f2).unwrap())
        };

        let pkr = SharingFrame {
            version: Some(SharingVersion::V1 as i32),
            v1: Some(SharingV1Frame {
                r#type: Some(SharingFrameType::PairedKeyResult as i32),
                paired_key_result: Some(PairedKeyResultFrame {
                    status: Some(PairedKeyResultStatus::Unable as i32),
                    os_type: None,
                }),
                ..Default::default()
            }),
        };
        let (a, b) = send_sharing(&mut ch, pkr, 201);
        write_frame(&mut stream, &a).await.unwrap();
        write_frame(&mut stream, &b).await.unwrap();

        let pke = SharingFrame {
            version: Some(SharingVersion::V1 as i32),
            v1: Some(SharingV1Frame {
                r#type: Some(SharingFrameType::PairedKeyEncryption as i32),
                paired_key_encryption: Some(PairedKeyEncryptionFrame {
                    signed_data: Some(vec![1; 72]),
                    secret_id_hash: Some(vec![2; 6]),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        let (c, d) = send_sharing(&mut ch, pke, 202);
        write_frame(&mut stream, &c).await.unwrap();
        write_frame(&mut stream, &d).await.unwrap();

        // Client replies PairedKeyResult + IntroductionFrame
        let _r1 = read_frame(&mut stream).await.unwrap();
        let _r1l = read_frame(&mut stream).await.unwrap();
        let _r2 = read_frame(&mut stream).await.unwrap();
        let _r2l = read_frame(&mut stream).await.unwrap();

        let acc = SharingFrame {
            version: Some(SharingVersion::V1 as i32),
            v1: Some(SharingV1Frame {
                r#type: Some(SharingFrameType::Response as i32),
                connection_response: Some(SharingConnectionResponseFrame {
                    status: Some(SharingResponseStatus::Accept as i32),
                }),
                ..Default::default()
            }),
        };
        let (e, f) = send_sharing(&mut ch, acc, 203);
        write_frame(&mut stream, &e).await.unwrap();
        write_frame(&mut stream, &f).await.unwrap();

        let _txt1 = read_frame(&mut stream).await.unwrap();
        let _txt2 = read_frame(&mut stream).await.unwrap();
        // Close without sending PayloadReceivedAck
    });

    let cfg = SessionConfig {
        prefer_p2p: false,
        ..Default::default()
    };
    let res = run_outbound_session(addr, OutboundPayload::Text("ok".into()), &cfg).await;
    assert!(
        res.is_ok(),
        "outbound must succeed when all bytes are written even without PayloadReceivedAck"
    );
    server_task.await.unwrap();
}

#[tokio::test]
async fn e2e_bwu_rejects_mismatched_endpoint_id() {
    use prost::Message;
    use quickshare_rs::crypto::Ukey2ClientHandshake;
    use quickshare_rs::proto::offline::*;
    use quickshare_rs::session::{read_frame, write_frame};

    let tmp_dir = std::env::temp_dir().join("quickshare_rs_e2e_bwu_auth");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let recv_cfg = SessionConfig {
        device_name: "Receiver-Auth".into(),
        device_type: DeviceType::Laptop,
        prefer_p2p: true,
        os_wifi_connect: false,
        direct_ap: None,
        lazy_p2p_ap: false,
    };
    let p2p_bind = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    let out_dir = tmp_dir.clone();
    let recv_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        run_inbound_session(stream, &out_dir, &recv_cfg, p2p_bind, |_, _, _| true).await
    });

    // Connect as outbound client, complete UKEY2, read BWU UpgradePathAvailable,
    // and first connect to the upgrade port with a WRONG endpoint_id.
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::ConnectionRequest as i32),
            connection_request: Some(ConnectionRequestFrame {
                endpoint_id: Some("REAL".into()),
                endpoint_name: Some("Sender".into()),
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    write_frame(&mut stream, &req.encode_to_vec()).await.unwrap();

    let (hs, cinit) = Ukey2ClientHandshake::start().unwrap();
    write_frame(&mut stream, &cinit).await.unwrap();
    let sinit = read_frame(&mut stream).await.unwrap();
    let (cfin, mut ch) = hs.finish(&sinit).unwrap();
    write_frame(&mut stream, &cfin).await.unwrap();

    let acc = OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::ConnectionResponse as i32),
            connection_response: Some(ConnectionResponseFrame {
                status: Some(0),
                response: Some(ResponseStatus::Accept as i32),
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    write_frame(&mut stream, &acc.encode_to_vec()).await.unwrap();
    let _peer_resp = read_frame(&mut stream).await.unwrap();

    // Read PairedKeyEncryption (2 frames) then UpgradePathAvailable
    let pke1 = read_frame(&mut stream).await.unwrap();
    let _ = ch.decrypt_frame(&pke1).unwrap();
    let pke2 = read_frame(&mut stream).await.unwrap();
    let _ = ch.decrypt_frame(&pke2).unwrap();
    let bwu_raw = read_frame(&mut stream).await.unwrap();
    let bwu_frame = ch.decrypt_frame(&bwu_raw).unwrap();
    let bwu = bwu_frame.v1.unwrap().bandwidth_upgrade_negotiation.unwrap();
    let up_info = bwu.upgrade_path_info.unwrap();
    let sock = up_info.wifi_lan_socket.unwrap();
    let up_port = sock.wifi_port.unwrap() as u16;
    let up_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), up_port);

    // Rogue connection with wrong endpoint_id must NOT receive ClientIntroductionAck
    let mut rogue = tokio::net::TcpStream::connect(up_addr).await.unwrap();
    let rogue_intro = OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::BandwidthUpgradeNegotiation as i32),
            bandwidth_upgrade_negotiation: Some(BandwidthUpgradeNegotiationFrame {
                event_type: Some(BwuEventType::ClientIntroduction as i32),
                client_introduction: Some(ClientIntroduction {
                    endpoint_id: Some("EVIL".into()),
                    supports_disabling_encryption: Some(false),
                    last_endpoint_id: bwu.client_introduction.and_then(|c| c.last_endpoint_id),
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    write_frame(&mut rogue, &rogue_intro.encode_to_vec()).await.unwrap();
    let ack_res = tokio::time::timeout(
        std::time::Duration::from_millis(300),
        read_frame(&mut rogue),
    )
    .await;
    assert!(
        !matches!(ack_res, Ok(Ok(_))),
        "rogue upgrade socket with wrong endpoint_id must be rejected"
    );

    drop(stream);
    let _ = recv_task.await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn e2e_outbound_fails_on_payload_error() {
    use prost::Message;
    use quickshare_rs::crypto::Ukey2ServerHandshake;
    use quickshare_rs::proto::offline::*;
    use quickshare_rs::proto::sharing::*;
    use quickshare_rs::session::{read_frame, write_frame};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _req = read_frame(&mut stream).await.unwrap();
        let client_init = read_frame(&mut stream).await.unwrap();
        let (hs, server_init) = Ukey2ServerHandshake::accept_client_init(&client_init).unwrap();
        write_frame(&mut stream, &server_init).await.unwrap();
        let client_finish = read_frame(&mut stream).await.unwrap();
        let mut ch = hs.finish(&client_finish).unwrap();

        let _peer_resp = read_frame(&mut stream).await.unwrap();
        let resp = OfflineFrame {
            version: Some(OfflineVersion::V1 as i32),
            v1: Some(OfflineV1Frame {
                r#type: Some(OfflineFrameType::ConnectionResponse as i32),
                connection_response: Some(ConnectionResponseFrame {
                    status: Some(0),
                    response: Some(ResponseStatus::Accept as i32),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        write_frame(&mut stream, &resp.encode_to_vec()).await.unwrap();

        let raw_pke = read_frame(&mut stream).await.unwrap();
        let _ = ch.decrypt_frame(&raw_pke).unwrap();
        let raw_pke_last = read_frame(&mut stream).await.unwrap();
        let _ = ch.decrypt_frame(&raw_pke_last).unwrap();

        let send_sharing = |ch: &mut quickshare_rs::crypto::SecureChannel, sf: SharingFrame, pid: i64| {
            let bytes = sf.encode_to_vec();
            let hdr = PayloadHeader {
                id: Some(pid),
                r#type: Some(PayloadType::Bytes as i32),
                total_size: Some(bytes.len() as i64),
                is_sensitive: Some(false),
                ..Default::default()
            };
            let f1 = OfflineFrame {
                version: Some(OfflineVersion::V1 as i32),
                v1: Some(OfflineV1Frame {
                    r#type: Some(OfflineFrameType::PayloadTransfer as i32),
                    payload_transfer: Some(PayloadTransferFrame {
                        packet_type: Some(PacketType::Data as i32),
                        payload_header: Some(hdr.clone()),
                        payload_chunk: Some(PayloadChunk {
                            flags: Some(0),
                            offset: Some(0),
                            body: Some(bytes),
                            index: None,
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            };
            let f2 = OfflineFrame {
                version: Some(OfflineVersion::V1 as i32),
                v1: Some(OfflineV1Frame {
                    r#type: Some(OfflineFrameType::PayloadTransfer as i32),
                    payload_transfer: Some(PayloadTransferFrame {
                        packet_type: Some(PacketType::Data as i32),
                        payload_header: Some(hdr),
                        payload_chunk: Some(PayloadChunk {
                            flags: Some(CHUNK_FLAG_LAST),
                            offset: Some(0),
                            body: Some(Vec::new()),
                            index: None,
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            };
            (ch.encrypt_frame(&f1).unwrap(), ch.encrypt_frame(&f2).unwrap())
        };

        let pkr = SharingFrame {
            version: Some(SharingVersion::V1 as i32),
            v1: Some(SharingV1Frame {
                r#type: Some(SharingFrameType::PairedKeyResult as i32),
                paired_key_result: Some(PairedKeyResultFrame {
                    status: Some(PairedKeyResultStatus::Unable as i32),
                    os_type: None,
                }),
                ..Default::default()
            }),
        };
        let (a, b) = send_sharing(&mut ch, pkr, 301);
        write_frame(&mut stream, &a).await.unwrap();
        write_frame(&mut stream, &b).await.unwrap();

        let pke = SharingFrame {
            version: Some(SharingVersion::V1 as i32),
            v1: Some(SharingV1Frame {
                r#type: Some(SharingFrameType::PairedKeyEncryption as i32),
                paired_key_encryption: Some(PairedKeyEncryptionFrame {
                    signed_data: Some(vec![1; 72]),
                    secret_id_hash: Some(vec![2; 6]),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        let (c, d) = send_sharing(&mut ch, pke, 302);
        write_frame(&mut stream, &c).await.unwrap();
        write_frame(&mut stream, &d).await.unwrap();

        let r1 = read_frame(&mut stream).await.unwrap();
        let _ = ch.decrypt_frame(&r1).unwrap();
        let r1l = read_frame(&mut stream).await.unwrap();
        let _ = ch.decrypt_frame(&r1l).unwrap();
        let r2 = read_frame(&mut stream).await.unwrap();
        let _ = ch.decrypt_frame(&r2).unwrap();
        let r2l = read_frame(&mut stream).await.unwrap();
        let _ = ch.decrypt_frame(&r2l).unwrap();

        let acc = SharingFrame {
            version: Some(SharingVersion::V1 as i32),
            v1: Some(SharingV1Frame {
                r#type: Some(SharingFrameType::Response as i32),
                connection_response: Some(SharingConnectionResponseFrame {
                    status: Some(SharingResponseStatus::Accept as i32),
                }),
                ..Default::default()
            }),
        };
        let (e, f) = send_sharing(&mut ch, acc, 303);
        write_frame(&mut stream, &e).await.unwrap();
        write_frame(&mut stream, &f).await.unwrap();

        let txt1_raw = read_frame(&mut stream).await.unwrap();
        let txt1 = ch.decrypt_frame(&txt1_raw).unwrap();
        let _txt2 = read_frame(&mut stream).await.unwrap();
        let txt_hdr = txt1.v1.unwrap().payload_transfer.unwrap().payload_header.unwrap();

        let err_frame = OfflineFrame {
            version: Some(OfflineVersion::V1 as i32),
            v1: Some(OfflineV1Frame {
                r#type: Some(OfflineFrameType::PayloadTransfer as i32),
                payload_transfer: Some(PayloadTransferFrame {
                    packet_type: Some(PacketType::Control as i32),
                    payload_header: Some(txt_hdr),
                    payload_chunk: None,
                    control_message: Some(ControlMessage {
                        event: Some(ControlEventType::PayloadError as i32),
                        offset: Some(0),
                    }),
                }),
                ..Default::default()
            }),
        };
        write_frame(&mut stream, &ch.encrypt_frame(&err_frame).unwrap()).await.unwrap();
    });

    let cfg = SessionConfig {
        prefer_p2p: false,
        ..Default::default()
    };
    let res = run_outbound_session(addr, OutboundPayload::Text("ok".into()), &cfg).await;
    assert!(res.is_err(), "outbound must fail when peer sends PayloadError");
    server_task.await.unwrap();
}

#[tokio::test]
async fn e2e_inbound_missing_file_size_preserves_complete_file() {
    use prost::Message;
    use quickshare_rs::crypto::Ukey2ClientHandshake;
    use quickshare_rs::proto::offline::*;
    use quickshare_rs::proto::sharing::*;
    use quickshare_rs::session::{read_frame, write_frame};

    let tmp_dir = std::env::temp_dir().join("quickshare_rs_e2e_missing_size");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let out_dir = tmp_dir.join("out");
    let out_dir_c = out_dir.clone();

    let recv_cfg = SessionConfig {
        prefer_p2p: false,
        ..Default::default()
    };
    let recv_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        run_inbound_session(stream, &out_dir_c, &recv_cfg, None, |_, _, _| true)
            .await
            .unwrap()
    });

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::ConnectionRequest as i32),
            connection_request: Some(ConnectionRequestFrame {
                endpoint_id: Some("NOSZ".into()),
                endpoint_name: Some("Sender".into()),
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    write_frame(&mut stream, &req.encode_to_vec()).await.unwrap();

    let (hs, cinit) = Ukey2ClientHandshake::start().unwrap();
    write_frame(&mut stream, &cinit).await.unwrap();
    let sinit = read_frame(&mut stream).await.unwrap();
    let (cfin, mut ch) = hs.finish(&sinit).unwrap();
    write_frame(&mut stream, &cfin).await.unwrap();

    let acc = OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::ConnectionResponse as i32),
            connection_response: Some(ConnectionResponseFrame {
                status: Some(0),
                response: Some(ResponseStatus::Accept as i32),
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    write_frame(&mut stream, &acc.encode_to_vec()).await.unwrap();
    let _peer_resp = read_frame(&mut stream).await.unwrap();

    let pke1 = read_frame(&mut stream).await.unwrap();
    let _ = ch.decrypt_frame(&pke1).unwrap();
    let pke2 = read_frame(&mut stream).await.unwrap();
    let _ = ch.decrypt_frame(&pke2).unwrap();

    let send_bytes_payload =
        |ch: &mut quickshare_rs::crypto::SecureChannel, sf: SharingFrame, pid: i64| {
            let bytes = sf.encode_to_vec();
            let hdr = PayloadHeader {
                id: Some(pid),
                r#type: Some(PayloadType::Bytes as i32),
                total_size: Some(bytes.len() as i64),
                is_sensitive: Some(false),
                ..Default::default()
            };
            let f1 = OfflineFrame {
                version: Some(OfflineVersion::V1 as i32),
                v1: Some(OfflineV1Frame {
                    r#type: Some(OfflineFrameType::PayloadTransfer as i32),
                    payload_transfer: Some(PayloadTransferFrame {
                        packet_type: Some(PacketType::Data as i32),
                        payload_header: Some(hdr.clone()),
                        payload_chunk: Some(PayloadChunk {
                            flags: Some(0),
                            offset: Some(0),
                            body: Some(bytes),
                            index: None,
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            };
            let f2 = OfflineFrame {
                version: Some(OfflineVersion::V1 as i32),
                v1: Some(OfflineV1Frame {
                    r#type: Some(OfflineFrameType::PayloadTransfer as i32),
                    payload_transfer: Some(PayloadTransferFrame {
                        packet_type: Some(PacketType::Data as i32),
                        payload_header: Some(hdr),
                        payload_chunk: Some(PayloadChunk {
                            flags: Some(CHUNK_FLAG_LAST),
                            offset: Some(0),
                            body: Some(Vec::new()),
                            index: None,
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            };
            (ch.encrypt_frame(&f1).unwrap(), ch.encrypt_frame(&f2).unwrap())
        };

    let pke = SharingFrame {
        version: Some(SharingVersion::V1 as i32),
        v1: Some(SharingV1Frame {
            r#type: Some(SharingFrameType::PairedKeyEncryption as i32),
            paired_key_encryption: Some(PairedKeyEncryptionFrame {
                signed_data: Some(vec![1; 72]),
                secret_id_hash: Some(vec![2; 6]),
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    let (a, b) = send_bytes_payload(&mut ch, pke, 1);
    write_frame(&mut stream, &a).await.unwrap();
    write_frame(&mut stream, &b).await.unwrap();

    let r1 = read_frame(&mut stream).await.unwrap();
    let _ = ch.decrypt_frame(&r1).unwrap();
    let r2 = read_frame(&mut stream).await.unwrap();
    let _ = ch.decrypt_frame(&r2).unwrap();

    // Introduce file with `size: None`!
    let intro = SharingFrame {
        version: Some(SharingVersion::V1 as i32),
        v1: Some(SharingV1Frame {
            r#type: Some(SharingFrameType::Introduction as i32),
            introduction: Some(IntroductionFrame {
                file_metadata: vec![FileMetadata {
                    name: Some("nosize.txt".into()),
                    r#type: Some(FileType::Document as i32),
                    payload_id: Some(2001),
                    size: None,
                    mime_type: Some("text/plain".into()),
                    id: Some(1),
                    parent_folder: None,
                }],
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    let (c, d) = send_bytes_payload(&mut ch, intro, 2);
    write_frame(&mut stream, &c).await.unwrap();
    write_frame(&mut stream, &d).await.unwrap();

    let acc1 = read_frame(&mut stream).await.unwrap();
    let _ = ch.decrypt_frame(&acc1).unwrap();
    let acc2 = read_frame(&mut stream).await.unwrap();
    let _ = ch.decrypt_frame(&acc2).unwrap();

    let hdr = PayloadHeader {
        id: Some(2001),
        r#type: Some(PayloadType::File as i32),
        total_size: None,
        file_name: Some("nosize.txt".into()),
        ..Default::default()
    };
    let f1 = OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::PayloadTransfer as i32),
            payload_transfer: Some(PayloadTransferFrame {
                packet_type: Some(PacketType::Data as i32),
                payload_header: Some(hdr.clone()),
                payload_chunk: Some(PayloadChunk {
                    flags: Some(0),
                    offset: Some(0),
                    body: Some(b"hello world".to_vec()),
                    index: None,
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    let f2 = OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::PayloadTransfer as i32),
            payload_transfer: Some(PayloadTransferFrame {
                packet_type: Some(PacketType::Data as i32),
                payload_header: Some(hdr),
                payload_chunk: Some(PayloadChunk {
                    flags: Some(CHUNK_FLAG_LAST),
                    offset: Some(11),
                    body: Some(Vec::new()),
                    index: None,
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    write_frame(&mut stream, &ch.encrypt_frame(&f1).unwrap()).await.unwrap();
    write_frame(&mut stream, &ch.encrypt_frame(&f2).unwrap()).await.unwrap();
    drop(stream);

    let recvd = recv_task.await.unwrap();
    assert_eq!(recvd.files.len(), 1);
    assert!(recvd.partial_error.is_none());
    assert_eq!(std::fs::read(&recvd.files[0]).unwrap(), b"hello world");

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn e2e_partial_transfer_cleans_part_and_reports_landed_files() {
    use prost::Message;
    use quickshare_rs::crypto::Ukey2ClientHandshake;
    use quickshare_rs::proto::offline::*;
    use quickshare_rs::proto::sharing::*;
    use quickshare_rs::session::{read_frame, write_frame};

    let tmp_dir = std::env::temp_dir().join("quickshare_rs_e2e_partial");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let recv_cfg = SessionConfig {
        device_name: "Receiver-Partial".into(),
        device_type: DeviceType::Laptop,
        prefer_p2p: false,
        os_wifi_connect: false,
        direct_ap: None,
        lazy_p2p_ap: false,
    };
    let out_dir = tmp_dir.join("out");
    let out_dir_c = out_dir.clone();
    let recv_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        run_inbound_session(stream, &out_dir_c, &recv_cfg, None, |_, _, _| true)
            .await
            .unwrap()
    });

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::ConnectionRequest as i32),
            connection_request: Some(ConnectionRequestFrame {
                endpoint_id: Some("PART".into()),
                endpoint_name: Some("Sender".into()),
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    write_frame(&mut stream, &req.encode_to_vec()).await.unwrap();

    let (hs, cinit) = Ukey2ClientHandshake::start().unwrap();
    write_frame(&mut stream, &cinit).await.unwrap();
    let sinit = read_frame(&mut stream).await.unwrap();
    let (cfin, mut ch) = hs.finish(&sinit).unwrap();
    write_frame(&mut stream, &cfin).await.unwrap();

    let acc = OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::ConnectionResponse as i32),
            connection_response: Some(ConnectionResponseFrame {
                status: Some(0),
                response: Some(ResponseStatus::Accept as i32),
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    write_frame(&mut stream, &acc.encode_to_vec()).await.unwrap();
    let _peer_resp = read_frame(&mut stream).await.unwrap();

    // Read receiver's PairedKeyEncryption
    let pke1 = read_frame(&mut stream).await.unwrap();
    let _ = ch.decrypt_frame(&pke1).unwrap();
    let pke2 = read_frame(&mut stream).await.unwrap();
    let _ = ch.decrypt_frame(&pke2).unwrap();

    let send_bytes_payload =
        |ch: &mut quickshare_rs::crypto::SecureChannel, sf: SharingFrame, pid: i64| {
            let bytes = sf.encode_to_vec();
            let hdr = PayloadHeader {
                id: Some(pid),
                r#type: Some(PayloadType::Bytes as i32),
                total_size: Some(bytes.len() as i64),
                is_sensitive: Some(false),
                ..Default::default()
            };
            let f1 = OfflineFrame {
                version: Some(OfflineVersion::V1 as i32),
                v1: Some(OfflineV1Frame {
                    r#type: Some(OfflineFrameType::PayloadTransfer as i32),
                    payload_transfer: Some(PayloadTransferFrame {
                        packet_type: Some(PacketType::Data as i32),
                        payload_header: Some(hdr.clone()),
                        payload_chunk: Some(PayloadChunk {
                            flags: Some(0),
                            offset: Some(0),
                            body: Some(bytes),
                            index: None,
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            };
            let f2 = OfflineFrame {
                version: Some(OfflineVersion::V1 as i32),
                v1: Some(OfflineV1Frame {
                    r#type: Some(OfflineFrameType::PayloadTransfer as i32),
                    payload_transfer: Some(PayloadTransferFrame {
                        packet_type: Some(PacketType::Data as i32),
                        payload_header: Some(hdr),
                        payload_chunk: Some(PayloadChunk {
                            flags: Some(CHUNK_FLAG_LAST),
                            offset: Some(0),
                            body: Some(Vec::new()),
                            index: None,
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            };
            (ch.encrypt_frame(&f1).unwrap(), ch.encrypt_frame(&f2).unwrap())
        };

    // Send PairedKeyEncryption + Introduction with 2 files
    let pke = SharingFrame {
        version: Some(SharingVersion::V1 as i32),
        v1: Some(SharingV1Frame {
            r#type: Some(SharingFrameType::PairedKeyEncryption as i32),
            paired_key_encryption: Some(PairedKeyEncryptionFrame {
                signed_data: Some(vec![1; 72]),
                secret_id_hash: Some(vec![2; 6]),
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    let (a, b) = send_bytes_payload(&mut ch, pke, 1);
    write_frame(&mut stream, &a).await.unwrap();
    write_frame(&mut stream, &b).await.unwrap();

    // Read receiver's PairedKeyResult
    let r1 = read_frame(&mut stream).await.unwrap();
    let _ = ch.decrypt_frame(&r1).unwrap();
    let r2 = read_frame(&mut stream).await.unwrap();
    let _ = ch.decrypt_frame(&r2).unwrap();

    let intro = SharingFrame {
        version: Some(SharingVersion::V1 as i32),
        v1: Some(SharingV1Frame {
            r#type: Some(SharingFrameType::Introduction as i32),
            introduction: Some(IntroductionFrame {
                file_metadata: vec![
                    FileMetadata {
                        name: Some("good.txt".into()),
                        r#type: Some(FileType::Document as i32),
                        payload_id: Some(1001),
                        size: Some(5),
                        mime_type: Some("text/plain".into()),
                        id: Some(1),
                        parent_folder: None,
                    },
                    FileMetadata {
                        name: Some("broken.txt".into()),
                        r#type: Some(FileType::Document as i32),
                        payload_id: Some(1002),
                        size: Some(100),
                        mime_type: Some("text/plain".into()),
                        id: Some(2),
                        parent_folder: None,
                    },
                ],
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    let (c, d) = send_bytes_payload(&mut ch, intro, 2);
    write_frame(&mut stream, &c).await.unwrap();
    write_frame(&mut stream, &d).await.unwrap();

    // Read receiver's Accept response
    let acc1 = read_frame(&mut stream).await.unwrap();
    let _ = ch.decrypt_frame(&acc1).unwrap();
    let acc2 = read_frame(&mut stream).await.unwrap();
    let _ = ch.decrypt_frame(&acc2).unwrap();

    // Send good.txt completely (5 bytes)
    let hdr1 = PayloadHeader {
        id: Some(1001),
        r#type: Some(PayloadType::File as i32),
        total_size: Some(5),
        file_name: Some("good.txt".into()),
        ..Default::default()
    };
    let g1 = OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::PayloadTransfer as i32),
            payload_transfer: Some(PayloadTransferFrame {
                packet_type: Some(PacketType::Data as i32),
                payload_header: Some(hdr1.clone()),
                payload_chunk: Some(PayloadChunk {
                    flags: Some(0),
                    offset: Some(0),
                    body: Some(b"hello".to_vec()),
                    index: None,
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    let g2 = OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::PayloadTransfer as i32),
            payload_transfer: Some(PayloadTransferFrame {
                packet_type: Some(PacketType::Data as i32),
                payload_header: Some(hdr1),
                payload_chunk: Some(PayloadChunk {
                    flags: Some(CHUNK_FLAG_LAST),
                    offset: Some(5),
                    body: Some(Vec::new()),
                    index: None,
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    write_frame(&mut stream, &ch.encrypt_frame(&g1).unwrap()).await.unwrap();
    write_frame(&mut stream, &ch.encrypt_frame(&g2).unwrap()).await.unwrap();

    // Send broken.txt truncated (only 3 of 100 bytes), then drop socket
    let hdr2 = PayloadHeader {
        id: Some(1002),
        r#type: Some(PayloadType::File as i32),
        total_size: Some(100),
        file_name: Some("broken.txt".into()),
        ..Default::default()
    };
    let b1 = OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::PayloadTransfer as i32),
            payload_transfer: Some(PayloadTransferFrame {
                packet_type: Some(PacketType::Data as i32),
                payload_header: Some(hdr2),
                payload_chunk: Some(PayloadChunk {
                    flags: Some(0),
                    offset: Some(0),
                    body: Some(b"abc".to_vec()),
                    index: None,
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    write_frame(&mut stream, &ch.encrypt_frame(&b1).unwrap()).await.unwrap();
    drop(stream);

    let recvd = recv_task.await.unwrap();
    assert_eq!(recvd.files.len(), 1);
    assert_eq!(std::fs::read(&recvd.files[0]).unwrap(), b"hello");
    assert!(!out_dir.join("broken.txt").exists());
    assert!(!out_dir.join("broken.txt.part").exists());
    assert!(recvd.partial_error.is_some());

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn e2e_wifi_hotspot_bwu_offer_for_android_peer() {
    use prost::Message;
    use quickshare_rs::crypto::Ukey2ClientHandshake;
    use quickshare_rs::p2p::DirectApConfig;
    use quickshare_rs::proto::offline::*;
    use quickshare_rs::session::{read_frame, write_frame};

    let tmp_dir = std::env::temp_dir().join("quickshare_rs_e2e_hotspot_bwu");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let recv_cfg = SessionConfig {
        device_name: "Receiver-SoftAP".into(),
        device_type: DeviceType::Laptop,
        prefer_p2p: true,
        os_wifi_connect: false,
        direct_ap: Some(DirectApConfig {
            kind: quickshare_rs::wifi_direct::ApBackendKind::MobileHotspot,
            ssid: "DIRECT-QS-99".into(),
            password: "testpassword1".into(),
            ip: Some(Ipv4Addr::new(192, 168, 137, 1)),
        }),
        lazy_p2p_ap: false,
    };
    let out_dir = tmp_dir.clone();
    let recv_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        run_inbound_session(stream, &out_dir, &recv_cfg, None, |_, _, _| true).await
    });

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::ConnectionRequest as i32),
            connection_request: Some(ConnectionRequestFrame {
                endpoint_id: Some("ANDR".into()),
                endpoint_name: Some("Pixel-Test".into()),
                mediums: vec![Medium::WifiHotspot as i32, Medium::WifiDirect as i32],
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    write_frame(&mut stream, &req.encode_to_vec()).await.unwrap();

    let (hs, cinit) = Ukey2ClientHandshake::start().unwrap();
    write_frame(&mut stream, &cinit).await.unwrap();
    let sinit = read_frame(&mut stream).await.unwrap();
    let (cfin, mut ch) = hs.finish(&sinit).unwrap();
    write_frame(&mut stream, &cfin).await.unwrap();

    let acc = OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::ConnectionResponse as i32),
            connection_response: Some(ConnectionResponseFrame {
                status: Some(0),
                response: Some(ResponseStatus::Accept as i32),
                os_info: Some(OsInfo {
                    r#type: Some(OsType::Android as i32),
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    write_frame(&mut stream, &acc.encode_to_vec()).await.unwrap();
    let _peer_resp = read_frame(&mut stream).await.unwrap();

    let pke1 = read_frame(&mut stream).await.unwrap();
    let _ = ch.decrypt_frame(&pke1).unwrap();
    let pke2 = read_frame(&mut stream).await.unwrap();
    let _ = ch.decrypt_frame(&pke2).unwrap();

    let bwu_raw = read_frame(&mut stream).await.unwrap();
    let bwu_frame = ch.decrypt_frame(&bwu_raw).unwrap();
    let bwu = bwu_frame.v1.unwrap().bandwidth_upgrade_negotiation.unwrap();
    assert_eq!(bwu.event_type, Some(BwuEventType::UpgradePathAvailable as i32));
    assert!(
        bwu.client_introduction.is_none(),
        "Android UpgradePathAvailable must not include custom client_introduction token"
    );
    let info = bwu.upgrade_path_info.unwrap();
    assert_eq!(info.medium, Some(Medium::WifiHotspot as i32));
    let hs_creds = info.wifi_hotspot_credentials.unwrap();
    assert_eq!(hs_creds.ssid.as_deref(), Some("DIRECT-QS-99"));
    assert_eq!(hs_creds.password.as_deref(), Some("testpassword1"));
    assert_eq!(hs_creds.gateway.as_deref(), Some("192.168.137.1"));
    assert!(hs_creds.port.unwrap_or(0) > 0);
    assert_eq!(hs_creds.frequency, Some(0));
    assert_eq!(hs_creds.address_candidates.len(), 1);

    drop(stream);
    let _ = recv_task.await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

