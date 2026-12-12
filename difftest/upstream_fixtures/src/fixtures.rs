// Copied from the unit tests in src/validation.rs of dnssec-prover 0.6.11 (MIT OR Apache-2.0),
// https://github.com/TheBlueMatt/dnssec-prover/blob/v0.6.11/src/validation.rs
//
// Three changes, and no others: `fn` became `pub fn`, the calls to the crate-private
// verify_rrsig and verify_dnskeys were dropped, and the crate-private `DnsKey::TYPE`, `DS::TYPE`
// and `Txt::TYPE` were replaced by their values, 48, 43 and 16. main.rs re-checks the resulting
// proofs with the public verify_rr_stream instead.
use dnssec_prover::rr::*;
use crate::{base64, FromHex};

pub fn root_dnskey() -> (Vec<DnsKey>, Vec<RR>) {
	let dnskeys = vec![DnsKey {
		name: ".".try_into().unwrap(), flags: 256, protocol: 3, alg: 8,
		pubkey: base64::decode("AwEAAcorNxNc9t0ue1ZenPjVMRujlQ2YLBJ0pR/4XMjHby9vr03cRxFSKnWpxeg5PL384D9VeqdS1bjrGyTsHtoagzI3NiXFd8sjHMOnZxu5pp/+UBIg7tasYgVMMdUiM1Yu/c+t30d1Qw/v6NYLNnOnywTu6HuUh7Y1sZRq/GZcrxLENXHQoyKpOrOr8R3+qd6wK69IKB80ZBZtkX9rdEqKJk+yYXjEZzZ0zkAFthmNgCreAoU9PVlU66dyOsaLjf3wKUlUm9SNOKs+tK6LuSmRbK6+1T/tPaRaMBSEuv2G6vXfnJ1uyMbGvtpRn/YDcvTjrp6DzE6XyF44QdwJ3oKx4ek=").unwrap(),
	}, DnsKey {
		name: ".".try_into().unwrap(), flags: 257, protocol: 3, alg: 8,
		pubkey: base64::decode("AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU=").unwrap(),
	}, DnsKey {
		name: ".".try_into().unwrap(), flags: 257, protocol: 3, alg: 8,
		pubkey: base64::decode("AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/cidltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHbGiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+siFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqpdVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUeayffKC73PYc=").unwrap(),
	}];
	let dnskey_rrsig = RRSig {
		name: ".".try_into().unwrap(), ty: 48, alg: 8, labels: 0, orig_ttl: 172800,
		expiration: 1797811200, inception: 1795996800, key_tag: 38696, key_name: ".".try_into().unwrap(),
		signature: base64::decode("ji+rHJIz/3bv7GzKgTMn1OS6O5gd8c6ADrZVejK+KoRDccxBiLoVfQO/ANX+RFuOfP161BFf05Pbl9BBpw4gcu4XuspfmPrLs9O1Tkigwcyks1y5Fqdza5t+pdPh5YCwp2CA3OfoWVdB8F6HW08WotzEebQGLQ6yr2COV0BJsOVz6JxxWwbZKOS531jg0CoJCGbbjkITWfGA57UzsetSE2pEcg2cebHnvPTJ74DlX76rR//0voRXJeXDHAC30qGwr4VZhLmvDR18UQnmlT+xhVqWwQLumYuAmG4B0omvRshanOLR8jTO753lzNKBlDcOMKDKfXqjvPCt7WIy5IAb0g==").unwrap(),
	};
	let rrs = vec![dnskeys[0].clone().into(), dnskeys[1].clone().into(), dnskeys[2].clone().into(), dnskey_rrsig.into()];
	(dnskeys, rrs)
}

pub fn com_dnskey() -> (Vec<DnsKey>, Vec<RR>) {
	let root_dnskeys = root_dnskey().0;
	let mut com_ds = vec![DS {
		name: "com.".try_into().unwrap(), key_tag: 19718, alg: 13, digest_type: 2,
		digest: Vec::from_hex("8ACBB0CD28F41250A80A491389424D341522D946B0DA0C0291F2D3D771D7805A").unwrap(),
	}];
	let ds_rrsig = RRSig {
		name: "com.".try_into().unwrap(), ty: 43, alg: 8, labels: 1, orig_ttl: 86400,
		expiration: 1797742800, inception: 1796616000, key_tag: 8763, key_name: ".".try_into().unwrap(),
		signature: base64::decode("hqFP9XrmyLKxm65UX/F8my9Jsf1eqAUKDytptAPmIozSdBFPgHHk6wJ1xJugMUn6vxDJf8IqlsOcfI5GtAMZCg5fGd1PwmA3a4OPepdaYoJ8t1q6nx+mQtw701W7H0HzJCRPNNXyZjGXGqM68g4JI8+YwVBXS62V2BZxWakpprb1uNmj5FsQiUiD99ymPcQBQsuzfwUMGxUTqUSMoh1z837cok+c2+zF67krTLQhyKeFTMyXwsb+ul2NjYrggguFX+gytF+Ofsh9TTfL6c2V7DScuMlwUZJWSNukPE8+QRkU/KLJH2p8gDctMpmWZG2ljmkLy54IfTw39n5JAUNAUw==").unwrap(),
	};
	let dnskeys = vec![DnsKey {
		name: "com.".try_into().unwrap(), flags: 256, protocol: 3, alg: 13,
		pubkey: base64::decode("vBLLq7dP9BoGpst/jDPHSoy1MHEYoXggjw+7v2yjzLWZg6CadVc4aIUSF2VO2o0Gm0eAIAgOt8seZnzFOEDBcQ==").unwrap(),
	}, DnsKey {
		name: "com.".try_into().unwrap(), flags: 257, protocol: 3, alg: 13,
		pubkey: base64::decode("tx8EZRAd2+K/DJRV0S+hbBzaRPS/G6JVNBitHzqpsGlz8huE61Ms9ANe6NSDLKJtiTBqfTJWDAywEp1FCsEINQ==").unwrap(),
	}];
	let dnskey_rrsig = RRSig {
		name: "com.".try_into().unwrap(), ty: 48, alg: 13, labels: 1, orig_ttl: 86400,
		expiration: 1797606155, inception: 1796309855, key_tag: 19718, key_name: "com.".try_into().unwrap(),
		signature: base64::decode("2rmdtsr56ewEX0/pxWHD7og07QfxoxwDjpuodD1ZRjJTNp2w/EjS23/O/5kE587Ao3ylbFq3ppzZkuLBAP2w2w==").unwrap(),
	};
	let rrs = vec![com_ds.pop().unwrap().into(), ds_rrsig.into(),
		dnskeys[0].clone().into(), dnskeys[1].clone().into(), dnskey_rrsig.into()];
	(dnskeys, rrs)
}

pub fn mattcorallo_dnskey() -> (Vec<DnsKey>, Vec<RR>) {
	let com_dnskeys = com_dnskey().0;
	// Note that mattcorallo.com. is in the middle of an algorithm rollover, with a DS for its new
	// algorithm 14 KSK published before the KSK itself is.
	let mattcorallo_ds = vec![DS {
		name: "mattcorallo.com.".try_into().unwrap(), key_tag: 9033, alg: 13, digest_type: 2,
		digest: Vec::from_hex("282511C1378832188575A172F29A89C09AC28C826FC4FE78534D4C6DF5EED2F0").unwrap(),
	}, DS {
		name: "mattcorallo.com.".try_into().unwrap(), key_tag: 34397, alg: 14, digest_type: 2,
		digest: Vec::from_hex("2A16FF537A2036826C235DB52DB7F29929DACE5B3474E952D97E374C4C61F7D2").unwrap(),
	}];
	let ds_rrsig = RRSig {
		name: "mattcorallo.com.".try_into().unwrap(), ty: 43, alg: 13, labels: 2, orig_ttl: 86400,
		expiration: 1797088249, inception: 1796479249, key_tag: 65344, key_name: "com.".try_into().unwrap(),
		signature: base64::decode("QPFVzJfLbO9xBCEU2pjZ86dgZ2o0HKUYu6UxtQjNEqCTxgXimq0heMKJDffl6O8ac6/YOW/fx9sTRsdVA1s2NA==").unwrap(),
	};
	let dnskeys = vec![DnsKey {
		name: "mattcorallo.com.".try_into().unwrap(), flags: 256, protocol: 3, alg: 13,
		pubkey: base64::decode("m9LZbvh8UUemeRlXAJgjcV8Ko67pVo4RDUFVhuMXop0ZaiaTYP1yKmT5o/qosbUKBJrKSoelPZbpMRVebeUgOg==").unwrap(),
	}, DnsKey {
		name: "mattcorallo.com.".try_into().unwrap(), flags: 256, protocol: 3, alg: 13,
		pubkey: base64::decode("zrI6evZLOabgsbcgxlJjsUE0bSk2/ZigBwCWYqlDbqVXUwUQzuxMlGXw585UypnWYilpXMrbWx2yVp3kKM1M+g==").unwrap(),
	}, DnsKey {
		name: "mattcorallo.com.".try_into().unwrap(), flags: 257, protocol: 3, alg: 13,
		pubkey: base64::decode("yN2riWFvCTElBchzLyt0U1RjCcXW+evRcq7Ap5EU6gOacleOXft49H2oQDcRqK6C/dJDPbZ52EB5C1WlIYDY4Q==").unwrap(),
	}];
	let dnskey_rrsig = RRSig {
		name: "mattcorallo.com.".try_into().unwrap(), ty: 48, alg: 13, labels: 2, orig_ttl: 604800,
		expiration: 1797704464, inception: 1796489464, key_tag: 9033, key_name: "mattcorallo.com.".try_into().unwrap(),
		signature: base64::decode("TCngkRuy4Rmu7RC395MfNFS55mE3x3lKwkAlAUxhj5Hn3Qo4BJWOIqrYksLL/f3JBYzi1fvy0RHLp22tMdfRxA==").unwrap(),
	};
	let rrs = vec![mattcorallo_ds[0].clone().into(), mattcorallo_ds[1].clone().into(),
		ds_rrsig.into(),
		dnskeys[0].clone().into(), dnskeys[1].clone().into(), dnskeys[2].clone().into(),
		dnskey_rrsig.into()];
	(dnskeys, rrs)
}

pub fn mattcorallo_txt_record() -> (Vec<Txt>, RRSig, RRSig) {
	let txts = vec![Txt {
		name: "matt.user._bitcoin-payment.mattcorallo.com.".try_into().unwrap(),
		data: "as long as it doesn't start with bitcoin:, other records should be ignored".try_into().unwrap(),
	}, Txt {
		name: "matt.user._bitcoin-payment.mattcorallo.com.".try_into().unwrap(),
		data: "bitcoin:bc1qztwy6xen3zdtt7z0vrgapmjtfz8acjkfp5fp7l?lno=lno1zr5qyugqgskrk70kqmuq7v3dnr2fnmhukps9n8hut48vkqpqnskt2svsqwjakp7k6pyhtkuxw7y2kqmsxlwruhzqv0zsnhh9q3t9xhx39suc6qsr07ekm5esdyum0w66mnx8vdquwvp7dp5jp7j3v5cp6aj0w329fnkqqv60q96sz5nkrc5r95qffx002q53tqdk8x9m2tmt85jtpmcycvfnrpx3lr45h2g7na3sec7xguctfzzcm8jjqtj5ya27te60j03vpt0vq9tm2n9yxl2hngfnmygesa25s4u4zlxewqpvp94xt7rur4rhxunwkthk9vly3lm5hh0pqv4aymcqejlgssnlpzwlggykkajp7yjs5jvr2agkyypcdlj280cy46jpynsezrcj2kwa2lyr8xvd6lfkph4xrxtk2xc3lpq".try_into().unwrap(),
	}];
	let txt_rrsig = RRSig {
		name: "matt.user._bitcoin-payment.mattcorallo.com.".try_into().unwrap(),
		ty: 16, alg: 13, labels: 5, orig_ttl: 3600, expiration: 1797796865,
		inception: 1796581865, key_tag: 42032, key_name: "mattcorallo.com.".try_into().unwrap(),
		signature: base64::decode("pxSaFV2+kv6btIsWKhAaJzS9U3uOqEE9Lie1qEQjbjYHFtp5FyF/HBMpgMLuqrRLlTRwLm9pw+GnEdZ9dgZ6EQ==").unwrap(),
	};
	let unpublished_key_txt_rrsig = RRSig {
		name: "matt.user._bitcoin-payment.mattcorallo.com.".try_into().unwrap(),
		ty: 16, alg: 14, labels: 5, orig_ttl: 3600, expiration: 1797642666,
		inception: 1796427666, key_tag: 1476, key_name: "mattcorallo.com.".try_into().unwrap(),
		signature: base64::decode("z5gzaorqQPv2ucZ8lz8bUhFf5+DbICLiCwi7xTKG4f5gSSN9Gilvd7AxVP7CbCrEycwN1NbcFtTTHqzLsSVXz6EwUtryx62le0w73vSSVG5w0h63Pztx92AzNhGOLYmx").unwrap(),
	};
	(txts, txt_rrsig, unpublished_key_txt_rrsig)
}
