//! Encryption for a group of devices: Group OSCORE (RFC 10021).
//!
//! One request goes to many devices. Each member can read it, and the signature shows which
//! member sent it. Requests to one member and all responses use the *pairwise mode*: a key that
//! only the two members have.
//!
//! Algorithms: AES-CCM-16-64-128, HKDF SHA-256, ES256 signatures and ECDH on P-256.
//!
//! ```
//! use coap_verified::edhoc::Identity;
//! use coap_verified::group::{Group, Settings, To};
//! use coap_verified::{Code, Message, OptionNumber, Type};
//!
//! let anna = Identity::for_group(&[1; 32], "Anna").unwrap();
//! let lamp = Identity::for_group(&[2; 32], "lamp").unwrap();
//! // The group manager gives the same settings to all members, on a secure way.
//! let settings = Settings {
//!     id: b"group 1", master_secret: &[7; 16], master_salt: &[], manager: b"credential",
//! };
//! let mut client = Group::new(&settings, &[1], anna.clone()).unwrap();
//! client.add(&[2], lamp.credential().clone()).unwrap();
//!
//! let on = Message::new(Type::NonConfirmable, Code::PUT, 0).payload(b"on");
//! let (message, binding) = client.protect_request(&on, To::Everyone).unwrap();
//! // Send `message` to the multicast address. Each response names its sender.
//! ```
//!
//! A server gives multicast datagrams to
//! [`Endpoint::receive_multicast`](crate::endpoint::Endpoint::receive_multicast), and then the
//! request to [`Group::open`].
//!
//! **Limits of a group key.** Each member can read all requests to the group. A member that
//! leaves still has the keys: make a new group with a new `id` and a new secret. This module
//! does not send keys to members; RFC 9594 describes one way.
//!
//! **Nonce rule:** the same as in [`crate::oscore`]. Save the result of [`Group::reserve`]
//! before you send, and call [`Group::restore`] after a restart.
//!
//! The signature covers `sign_protected` as an empty string. RFC 9338 section 3.3 can also be
//! read in the way that this field is absent. aiocoap and Eclipse Californium include it.
//!
//! No independent expert has reviewed this module.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use ccm::aead::{Aead, KeyInit, Payload};
use hkdf::Hkdf;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::edhoc::{shared, Credential, Identity};
use crate::hash::{echo_value, same_secret};
use crate::message::Code;
use crate::option::OptionNumber as N;
use crate::oscore::{
    bytes, derive, encrypt0, head, join_request, join_response, nonce, outer_response, piv_bytes,
    piv_value, read_text, refusal, secret, split_response, Aead128, Header, OscoreError, Secret,
    Split, State, MAX_SEQUENCE,
};
use crate::owned::Message;
use crate::server::{Policy, ReplyContext, Request, Response};

const SIGNATURE: usize = 64;

/// The values that all members share.
#[derive(Clone, Copy)]
pub struct Settings<'a> {
    /// The group identifier (Gid), up to 200 bytes. New keys need a new one.
    pub id: &'a [u8],
    /// 16 or more random bytes.
    pub master_secret: &'a [u8],
    pub master_salt: &'a [u8],
    /// The credential of the group manager. It makes a false copy of the group visible.
    pub manager: &'a [u8],
}

/// Who gets a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum To<'a> {
    /// All members can read it. It has a signature.
    Everyone,
    /// Only the member with this ID can read it. Send it to the address of that member.
    One(&'a [u8]),
}

struct Member {
    credential: Vec<u8>,
    verify: VerifyingKey,
    /// Key for messages from this member to the group.
    key: Aead128,
    /// Keys between this device and the member.
    send: Aead128,
    receive: Aead128,
    state: State,
    /// The replay window is lost. The next request must have this Echo value.
    recovering: Option<[u8; 8]>,
}

/// Connects the responses to a request. Keep it until the last response.
#[derive(Debug)]
pub struct GroupBinding {
    gid: Vec<u8>,
    kid: Vec<u8>,
    piv: Vec<u8>,
    /// The member at the other side. `None`: a request to all.
    peer: Option<Vec<u8>>,
    /// Server: put the own ID into the response.
    name_sender: bool,
    /// Server: the nonce of the request is used up.
    nonce_used: bool,
    /// Client: the newest sequence number from each server.
    newest: BTreeMap<Vec<u8>, Option<u64>>,
    reply: Option<ReplyContext>,
}

/// The keys of one member of a group.
pub struct Group {
    gid: Vec<u8>,
    id: Vec<u8>,
    manager: Vec<u8>,
    me: Identity,
    sign: SigningKey,
    /// Makes the keys of the members.
    prk: Secret<32>,
    sender_key: Secret<16>,
    sender: Aead128,
    common_iv: [u8; 13],
    signature_key: Secret<16>,
    members: BTreeMap<Vec<u8>, Member>,
    sequence: u64,
    reserved: Option<u64>,
    /// Set after a restart: members must prove that their requests are new.
    restored: Option<Secret<16>>,
}

impl core::fmt::Debug for Group {
    /// Does not show the keys.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Group")
            .field("group", &self.gid)
            .field("id", &self.id)
            .field("members", &self.members.len())
            .finish_non_exhaustive()
    }
}

impl Group {
    /// `id` is the Sender ID of this device in the group, up to 7 bytes. The group manager must
    /// give a different one to each member.
    ///
    /// If the keys of the group are older than this object, call [`Group::restore`] before you
    /// add members. Then an attacker cannot play old requests again.
    pub fn new(settings: &Settings, id: &[u8], me: Identity) -> Result<Self, OscoreError> {
        if id.len() > 7 || settings.id.len() > 200 {
            return Err(OscoreError::InvalidId);
        }
        let (extracted, kdf) =
            Hkdf::<Sha256>::extract(Some(settings.master_salt), settings.master_secret);
        let mut prk = secret();
        prk.copy_from_slice(&extracted);
        let gid = Some(settings.id);
        let (mut sender_key, mut signature_key) = (secret(), secret());
        let mut common_iv = [0; 13];
        derive(&kdf, id, gid, "Key", &mut *sender_key);
        derive(&kdf, &[], gid, "SEKey", &mut *signature_key);
        derive(&kdf, &[], gid, "IV", &mut common_iv);
        Ok(Self {
            gid: settings.id.to_vec(),
            id: id.to_vec(),
            manager: settings.manager.to_vec(),
            sign: SigningKey::from(&me.key),
            me,
            prk,
            sender: Aead128::new((&*sender_key).into()),
            sender_key,
            common_iv,
            signature_key,
            members: BTreeMap::new(),
            sequence: 0,
            reserved: None,
            restored: None,
        })
    }

    /// Adds a different member. The credential must have the full public key.
    pub fn add(&mut self, id: &[u8], credential: Credential) -> Result<(), OscoreError> {
        // A second add would make the replay window empty.
        if id.len() > 7 || id == self.id || self.members.contains_key(id) || !credential.full {
            return Err(OscoreError::InvalidId);
        }
        let kdf = Hkdf::<Sha256>::from_prk(&*self.prk).map_err(|_| OscoreError::InvalidId)?;
        let mut key = secret();
        derive(&kdf, id, Some(&self.gid), "Key", &mut *key);
        let shared = shared(&self.me.key, &credential.key);
        let mine = self.me.credential().ccs();
        let theirs = credential.ccs();
        // Section 2.5.1.
        let pairwise = |salt: &[u8; 16], sender: &[u8], from: &[u8], to: &[u8]| {
            let input = Zeroizing::new([from, to, &*shared].concat());
            let kdf = Hkdf::<Sha256>::new(Some(salt), &input);
            let mut key = secret();
            derive(&kdf, sender, Some(&self.gid), "Key", &mut *key);
            Aead128::new((&*key).into())
        };
        let member = Member {
            verify: VerifyingKey::from(&credential.key),
            key: Aead128::new((&*key).into()),
            send: pairwise(&self.sender_key, &self.id, mine, theirs),
            receive: pairwise(&key, id, theirs, mine),
            credential: theirs.to_vec(),
            state: State::default(),
            recovering: self.restored.as_ref().map(|s| echo_value(s, id, 0)),
        };
        self.members.insert(id.to_vec(), member);
        Ok(())
    }

    /// Reserves the next `count` sequence numbers. Save the result in permanent memory before
    /// you send more. See [`Context::reserve`](crate::oscore::Context::reserve).
    pub fn reserve(&mut self, count: u32) -> u64 {
        let limit = self.sequence.saturating_add(u64::from(count));
        self.reserved = Some(limit);
        limit
    }

    /// Continues after a restart, with the last result of [`Group::reserve`].
    ///
    /// The replay windows are lost. So [`Group::open`] answers the first request of each member
    /// with an encrypted 4.01 and an Echo value, and the member must send that value back in a
    /// request to this device only. `random` must be new random bytes after each restart.
    ///
    /// Call [`Group::reserve`] before you send.
    pub fn restore(&mut self, reserved: u64, random: [u8; 16]) {
        self.sequence = reserved;
        self.reserved = Some(reserved);
        self.restored = Some(Zeroizing::new(random));
        for (id, member) in &mut self.members {
            member.recovering = Some(echo_value(&random, &id[..], 0));
        }
    }

    /// True if the request belongs to this group. Use it to select one of many groups.
    pub fn matches(&self, oscore_option: &[u8]) -> bool {
        Header::parse_any(oscore_option).is_some_and(|h| h.kid_context == Some(&self.gid[..]))
    }

    fn next_piv(&mut self) -> Result<Vec<u8>, OscoreError> {
        if self.sequence > MAX_SEQUENCE {
            return Err(OscoreError::SequenceExhausted);
        }
        if self.reserved.is_some_and(|limit| self.sequence >= limit) {
            return Err(OscoreError::NotReserved);
        }
        self.sequence += 1;
        Ok(piv_bytes(self.sequence - 1))
    }

    /// Section 3.4.
    fn external_aad(&self, kid: &[u8], piv: &[u8], option: &[u8], sender: &[u8]) -> Vec<u8> {
        // Version 1; AES-CCM two times, ES256, ECDH-SS + HKDF-256.
        let mut a = vec![0x89, 1, 0x84, 10, 10, 0x26, 0x38, 26];
        let fields = [kid, piv, &[], &self.gid, option, sender, &self.manager];
        for field in fields {
            bytes(&mut a, field);
        }
        a
    }

    /// The bytes that the signature covers (RFC 9338 section 3.3).
    fn signed(external_aad: &[u8], ciphertext: &[u8]) -> Vec<u8> {
        let mut s = vec![0x85];
        head(&mut s, 3, 17);
        s.extend(b"CounterSignature0\x40\x40");
        bytes(&mut s, external_aad);
        bytes(&mut s, ciphertext);
        s
    }

    /// Section 4.2. `id` is the device that made `piv`.
    fn hide(&self, signature: &mut [u8], id: &[u8], piv: &[u8], request: bool) {
        let mut info = vec![0x84];
        bytes(&mut info, id);
        bytes(&mut info, &self.gid);
        info.push(0xf4 | u8::from(request));
        head(&mut info, 0, SIGNATURE);
        let mut stream = [0; SIGNATURE];
        let done = Hkdf::<Sha256>::new(Some(piv), &*self.signature_key).expand(&info, &mut stream);
        debug_assert!(done.is_ok());
        for (a, b) in signature.iter_mut().zip(stream) {
            *a ^= b;
        }
    }

    /// Client: encrypts a request.
    ///
    /// A request to all must be Non-confirmable (RFC 7252 section 8.1), and it must fit in one
    /// datagram. If a server answers 4.01 with an Echo option, send the request again with that
    /// option and [`To::One`].
    pub fn protect_request(
        &mut self,
        request: &Message,
        to: To,
    ) -> Result<(Message, GroupBinding), OscoreError> {
        let split = Split::new(request)?;
        let peer = match to {
            To::Everyone => None,
            To::One(id) if self.members.contains_key(id) => Some(id.to_vec()),
            To::One(_) => return Err(OscoreError::UnknownContext),
        };
        let piv = self.next_piv()?;
        let option = Header {
            piv: &piv,
            kid: Some(&self.id),
            kid_context: Some(&self.gid),
            group: peer.is_none(),
        }
        .encode();
        let mine = self.me.credential().ccs();
        let aad = self.external_aad(&self.id, &piv, &option, mine);
        let key = match &peer {
            Some(id) => &self.members[id].send,
            None => &self.sender,
        };
        let payload = Payload {
            msg: &split.text,
            aad: &encrypt0(&aad),
        };
        let n = nonce(&self.common_iv, &self.id, &piv);
        let mut data = key
            .encrypt(&n.into(), payload)
            .map_err(|_| OscoreError::EncryptionFailed)?;
        if peer.is_none() {
            let signature: Signature = self.sign.sign(&Self::signed(&aad, &data));
            let mut signature = signature.to_bytes();
            self.hide(&mut signature, &self.id, &piv, true);
            data.extend(signature);
        }
        let binding = GroupBinding {
            gid: self.gid.clone(),
            kid: self.id.clone(),
            piv,
            peer,
            name_sender: false,
            nonce_used: false,
            newest: BTreeMap::new(),
            reply: None,
        };
        Ok((split.message(request, option, data), binding))
    }

    /// Checks the signature first, and then decrypts.
    #[expect(clippy::too_many_arguments, reason = "each one is a separate input")]
    fn decrypt(
        &self,
        member: &Member,
        header: &Header,
        aad: &[u8],
        nonce_id: &[u8],
        nonce_piv: &[u8],
        request: bool,
        data: &[u8],
    ) -> Result<Vec<u8>, OscoreError> {
        let (key, data) = if header.group {
            let len = data.len().checked_sub(SIGNATURE);
            let (data, signature) = data.split_at(len.ok_or(OscoreError::DecryptionFailed)?);
            let mut signature = signature.to_vec();
            self.hide(&mut signature, nonce_id, nonce_piv, request);
            Signature::from_slice(&signature)
                .and_then(|s| member.verify.verify(&Self::signed(aad, data), &s))
                .map_err(|_| OscoreError::DecryptionFailed)?;
            (&member.key, data)
        } else {
            (&member.receive, data)
        };
        let payload = Payload {
            msg: data,
            aad: &encrypt0(aad),
        };
        key.decrypt(&nonce(&self.common_iv, nonce_id, nonce_piv).into(), payload)
            .map_err(|_| OscoreError::DecryptionFailed)
    }

    /// Client: decrypts a response. Returns the ID of the member that sent it too.
    ///
    /// Many members can answer one request. From each one, only newer responses are accepted.
    pub fn unprotect_response(
        &mut self,
        binding: &mut GroupBinding,
        response: &Message,
    ) -> Result<(Vec<u8>, Message), OscoreError> {
        if binding.gid != self.gid {
            return Err(OscoreError::UnknownContext);
        }
        let option = response.options.iter().find(|(n, _)| *n == N::OSCORE);
        let option = option.map(|(_, v)| &v[..]);
        let header = option.and_then(Header::parse_any);
        let (Some(option), Some(header)) = (option, header) else {
            return Err(OscoreError::InvalidOption);
        };
        let kid = match (header.kid, &binding.peer) {
            // The answer must come from the member that got the request.
            (Some(kid), Some(peer)) if kid != peer => return Err(OscoreError::UnknownContext),
            (Some(kid), _) => kid,
            (None, Some(peer)) => peer,
            (None, None) => return Err(OscoreError::InvalidOption),
        };
        if header.kid_context.is_some_and(|c| c != self.gid) {
            return Err(OscoreError::UnknownContext);
        }
        let member = self.members.get(kid).ok_or(OscoreError::UnknownContext)?;
        // Section 5.3.1.
        let sequence = (!header.piv.is_empty()).then(|| piv_value(header.piv));
        if binding.newest.get(kid).is_some_and(|n| sequence <= *n) {
            return Err(OscoreError::Replay);
        }
        let (id, piv) = match sequence {
            Some(_) => (kid, header.piv),
            None => (&binding.kid[..], &binding.piv[..]),
        };
        let aad = self.external_aad(&binding.kid, &binding.piv, option, &member.credential);
        let text = self.decrypt(member, &header, &aad, id, piv, false, &response.payload)?;
        let (message, _) = join_response(response, read_text(&text)?, header.piv)?;
        binding.newest.insert(kid.to_vec(), sequence);
        Ok((kid.to_vec(), message))
    }

    /// Server: decrypts a request. Returns the ID of the member that sent it too, so that your
    /// handler can check its rights.
    ///
    /// On an error, give the response in `Err` to the endpoint as it is.
    pub fn open(
        &mut self,
        request: &Request,
        policy: &Policy,
    ) -> Result<(Vec<u8>, Request, GroupBinding), Response> {
        let option = request.option(N::OSCORE);
        let header = option.and_then(Header::parse_any);
        let (Some(option), Some(header)) = (option, header) else {
            return Err(refusal(OscoreError::InvalidOption));
        };
        let Some(kid) = header.kid.filter(|_| !header.piv.is_empty()) else {
            return Err(refusal(OscoreError::InvalidOption));
        };
        // Its own ID is not in the list.
        let member = self.members.get(kid);
        let Some(member) = member.filter(|_| header.kid_context == Some(&self.gid[..])) else {
            return Err(refusal(OscoreError::UnknownContext));
        };
        let sequence = piv_value(header.piv);
        if member.recovering.is_none() && member.state.is_replay(sequence) {
            return Err(refusal(OscoreError::Replay));
        }
        let aad = self.external_aad(kid, header.piv, option, &member.credential);
        let opened = self
            .decrypt(
                member,
                &header,
                &aad,
                kid,
                header.piv,
                true,
                &request.payload,
            )
            .and_then(|text| read_text(&text))
            .map_err(refusal)?;
        let mut binding = GroupBinding {
            gid: self.gid.clone(),
            kid: kid.to_vec(),
            piv: header.piv.to_vec(),
            peer: Some(kid.to_vec()),
            name_sender: header.group,
            nonce_used: false,
            newest: BTreeMap::new(),
            reply: None,
        };
        let recovering = member.recovering;
        if let Some(echo) = recovering {
            let given = opened.1.iter().find(|(n, _)| *n == N::ECHO);
            // Another member can send a request to the group on to this device. So a proof
            // counts only in a request that is for this device alone (section 13.9).
            if header.group || given.is_none_or(|(_, v)| !same_secret(v, &echo)) {
                // The request can be a replay, so its nonce can be used up.
                binding.nonce_used = true;
                binding.reply = Some(request.context.inner());
                let r = Response::new(Code::UNAUTHORIZED).option(N::ECHO, &echo);
                return Err(self.seal(&mut binding, &r));
            }
        }
        // Only an authentic message can move the window.
        if let Some(member) = self.members.get_mut(kid) {
            if recovering.is_some() {
                member.recovering = None;
                member.state = State {
                    received: sequence,
                    window: u32::MAX,
                    ..State::default()
                };
            }
            member.state.record(sequence);
        }
        if !opened.0.is_request() {
            return Err(refusal(OscoreError::InvalidContent));
        }
        match join_request(request, opened, policy, false) {
            Ok(inner) => {
                binding.reply = Some(inner.context.clone());
                Ok((kid.to_vec(), inner, binding))
            }
            Err((context, response)) => {
                binding.reply = Some(context);
                Err(self.seal(&mut binding, &response))
            }
        }
    }

    /// Server: encrypts a response or a notification for the member that asked.
    ///
    /// Errors to a request for all give a plain error, which the endpoint does not send
    /// (RFC 10020 section 3.1.2).
    pub fn seal(&mut self, binding: &mut GroupBinding, response: &Response) -> Response {
        self.try_seal(binding, response)
            .unwrap_or_else(|_| Response::new(Code::INTERNAL_SERVER_ERROR))
    }

    fn try_seal(
        &mut self,
        binding: &mut GroupBinding,
        response: &Response,
    ) -> Result<Response, OscoreError> {
        // With new keys, the nonce of an old request could be used two times.
        if binding.gid != self.gid {
            return Err(OscoreError::UnknownContext);
        }
        if binding
            .reply
            .as_ref()
            .is_some_and(|c| c.is_suppressed(response))
        {
            return Ok(Response::new(response.code));
        }
        let (text, notification) = split_response(binding.reply.as_ref(), response)?;
        let own = if notification || binding.nonce_used {
            self.next_piv()?
        } else {
            Vec::new()
        };
        let peer = binding.peer.as_ref().and_then(|p| self.members.get(p));
        let peer = peer.ok_or(OscoreError::UnknownContext)?;
        let n = if own.is_empty() {
            binding.nonce_used = true;
            nonce(&self.common_iv, &binding.kid, &binding.piv)
        } else {
            nonce(&self.common_iv, &self.id, &own)
        };
        let option = Header {
            piv: &own,
            kid: binding.name_sender.then_some(&self.id[..]),
            kid_context: None,
            group: false,
        }
        .encode();
        let mine = self.me.credential().ccs();
        let aad = self.external_aad(&binding.kid, &binding.piv, &option, mine);
        let payload = Payload {
            msg: &text,
            aad: &encrypt0(&aad),
        };
        let data = peer.send.encrypt(&n.into(), payload);
        let data = data.map_err(|_| OscoreError::InvalidContent)?;
        Ok(outer_response(notification, &option, &data))
    }
}
