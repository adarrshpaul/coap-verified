//! Access tokens for devices: ACE-OAuth (RFC 9200) with the OSCORE profile (RFC 9203).
//!
//! A device does not have to know its clients. An authorization server decides who can do what, and
//! gives the client a token. The token has the rights and a fresh key, encrypted so that only the
//! device can read it.
//!
//! - Authorization server: [`TokenRequest::parse`], your decision, [`TokenKey::issue`], [`Grant`].
//! - Client: [`Login`] makes an OSCORE [`Context`] from a grant.
//! - Device: [`Guard`] accepts tokens, decrypts requests and checks the rights (RFC 9237). It
//!   forgets a token when it expires, or when it is on the list of revoked tokens (RFC 9770).
//!
//! ```
//! use coap_verified::ace::*;
//! use coap_verified::oscore::Material;
//! use coap_verified::server::{accept, Incoming, Policy, Request, Response};
//! use coap_verified::{Code, Message, OptionNumber as N, Type};
//!
//! let policy = Policy { recognize: vec![N::OSCORE], ..Policy::default() };
//! let request = |m: Message| match accept(&m.to_vec().unwrap(), &policy) {
//!     Incoming::Request(r) => r,
//!     other => panic!("{other:?}"),
//! };
//! // Use random numbers in place of all these constants.
//! let (shared_key, now) = ([1; 16], 1_800_000_000);
//!
//! // The authorization server permits GET on /lamp for one hour.
//! let material = Material::new(b"client 1", &[2; 16]);
//! let claims = Claims {
//!     audience: Some("lamp-7".into()),
//!     expires: now + 3600,
//!     rights: Rights::default().allow("/lamp", &[Code::GET]),
//!     key: TokenFor::New(material.clone()),
//!     ..Claims::default()
//! };
//! let token = TokenKey::new(&shared_key).issue(&claims, &[3; 13]);
//! let grant = Grant { token, expires_in: Some(3600), material: Some(material) };
//!
//! // The client logs in at the device.
//! let settings = Settings { audience: "lamp-7".into(), ..Settings::default() };
//! let mut device = Guard::new(settings, TokenKey::new(&shared_key));
//! let login = Login::new(&grant, b"c", [4; 8]).unwrap();
//! let answer = device.login(&request(login.request()), [5; 8], now);
//! let mut client = login.finish(&answer).unwrap();
//!
//! let get = Message::new(Type::Confirmable, Code::GET, 1).option(N::URI_PATH, b"lamp");
//! let (get, _) = client.protect_request(&get).unwrap();
//! let (get, mut access) = device.open(&request(get), &policy, now).unwrap();
//! assert_eq!(get.path(), ["lamp"]);
//! let _encrypted = device.seal(&mut access, &Response::content(0, b"on"), now);
//!
//! let put = Message::new(Type::Confirmable, Code::PUT, 2).option(N::URI_PATH, b"lamp");
//! let (put, _) = client.protect_request(&put).unwrap();
//! assert!(device.open(&request(put), &policy, now).is_err());
//! ```
//!
//! Not included: a device without a clock (`cnonce`, `exi`), tokens that the device must look up
//! (introspection), JSON, and tokens with a signature. No independent expert has reviewed this
//! module.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use sha2::{Digest, Sha256};

use crate::cbor::Value;
use crate::message::{Code, Type};
use crate::option::OptionNumber as N;
use crate::oscore::{Binding, Cipher, Context, Material, OscoreError, SoftwareAes};
use crate::owned::{Message, OwnedOption};
use crate::server::{Policy, Request, Response};
use crate::uri::Uri;

/// The Content-Format of all messages in this module.
pub const ACE_CBOR: u16 = 19;
const TOKEN: i128 = 1;
const EXPIRES_IN: i128 = 2;
const REQ_CNF: i128 = 4;
const AUDIENCE: i128 = 5;
const CNF: i128 = 8;
const SCOPE: i128 = 9;
const PROFILE: i128 = 38;
const NONCE1: i128 = 40;
const NONCE2: i128 = 42;
const CLIENT_ID: i128 = 43;
const SERVER_ID: i128 = 44;
/// The registered number of the OSCORE profile.
const COAP_OSCORE: i128 = 2;
/// Logins of one client that did not send an encrypted request yet.
const MAX_OPEN_LOGINS: usize = 4;
const MAX_CREATED: usize = 16;

/// What a client can do: the authorization information format (RFC 9237).
///
/// Everything that is not in the list is forbidden. A path stands only for itself, not for what is
/// below it, and `/lamp` does not permit `/lamp?x=1`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Rights(Vec<(String, u64)>);

/// Path and query, as in the options of a request.
type Target = (Vec<Vec<u8>>, Vec<Vec<u8>>);

fn method_bit(method: Code) -> u64 {
    match (method.class, method.detail) {
        (0, n @ 1..=31) => 1 << (n - 1),
        _ => 0,
    }
}

fn target_of(options: &[OwnedOption], path: u16, query: u16) -> Target {
    let all = |number| {
        let same = options.iter().filter(move |(n, _)| *n == number);
        same.map(|(_, v)| v.clone()).collect()
    };
    (all(path), all(query))
}

fn target_from(path: &str) -> Option<Target> {
    let uri = Uri::parse(&alloc::format!("coap://h{path}")).ok()?;
    let bytes = |all: Vec<String>| all.into_iter().map(String::into_bytes).collect();
    let is_path = path.starts_with('/');
    is_path.then(|| (bytes(uri.path), bytes(uri.query)))
}

impl Rights {
    /// Permits these methods on a path with its query, for example `/lamp`.
    pub fn allow(self, path: &str, methods: &[Code]) -> Self {
        self.add(path, methods.iter().fold(0, |all, m| all | method_bit(*m)))
    }

    /// Permits these methods on resources that a request of this client to `path` creates.
    pub fn allow_created(self, path: &str, methods: &[Code]) -> Self {
        self.add(
            path,
            methods.iter().fold(0, |all, m| all | method_bit(*m)) << 32,
        )
    }

    fn add(mut self, path: &str, methods: u64) -> Self {
        match self.0.iter_mut().find(|(p, _)| p == path) {
            Some((_, all)) => *all |= methods,
            None => self.0.push((path.into(), methods)),
        }
        self
    }

    /// The paths, with a bit for each method: GET is 1, POST 2, PUT 4, DELETE 8. The bits for
    /// created resources are 32 places higher.
    pub fn iter(&self) -> impl Iterator<Item = (&str, u64)> {
        self.0
            .iter()
            .map(|(path, methods)| (path.as_str(), *methods))
    }

    /// The rights that are in both lists. Use it to give a client not more than it can have.
    pub fn only(&self, limit: &Self) -> Self {
        let same = self.0.iter().filter_map(|(path, methods)| {
            let (_, most) = limit.0.iter().find(|(p, _)| p == path)?;
            (methods & most != 0).then(|| (path.clone(), methods & most))
        });
        Self(same.collect())
    }

    /// `None` if it is not correct, also for a path that no request can have.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let mut rights = Self::default();
        for pair in Value::parse(bytes).ok()?.as_array()? {
            let [path, methods] = pair.as_array()? else {
                return None;
            };
            target_from(path.as_text()?)?;
            rights = rights.add(path.as_text()?, u64::try_from(methods.as_int()?).ok()?);
        }
        Some(rights)
    }

    pub fn to_vec(&self) -> Vec<u8> {
        let pair = |(path, methods): (&str, u64)| {
            Value::Array(vec![path.into(), Value::Int(methods.into())])
        };
        Value::Array(self.iter().map(pair).collect()).to_vec()
    }

    /// The methods for this target. `None`: the target is not in the list.
    fn methods(&self, target: &Target) -> Option<u64> {
        let mut found = self.0.iter();
        let found = found.find(|(path, _)| target_from(path).as_ref() == Some(target));
        found.map(|(_, methods)| *methods)
    }
}

/// For which key a token is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenFor {
    /// A client that logs in with this key material. It must be new and random.
    New(Material),
    /// A client that is logged in with the material that has this ID. The token changes its rights.
    Known(Vec<u8>),
}

impl Default for TokenFor {
    fn default() -> Self {
        Self::Known(Vec::new())
    }
}

/// The content of a token. Times are in seconds since 1970.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Claims {
    pub issuer: Option<String>,
    /// The name of the device.
    pub audience: Option<String>,
    /// The device refuses a token without this time.
    pub expires: u64,
    pub not_before: Option<u64>,
    pub issued: Option<u64>,
    /// A name for the token itself.
    pub id: Option<Vec<u8>>,
    pub rights: Rights,
    pub key: TokenFor,
}

/// Why a token was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TokenError {
    /// It is not an encrypted CWT in the form that RFC 9770 section 3 requires.
    NotAToken,
    /// Wrong key or changed token.
    NotAuthentic,
    /// The content is not complete, or has parts that this module does not know.
    Claims,
}

/// The key that the authorization server shares with one device.
///
/// Give each device its own key: a device could make tokens for other devices with the same key.
pub struct TokenKey(SoftwareAes);

impl core::fmt::Debug for TokenKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TokenKey")
    }
}

impl TokenKey {
    pub fn new(key: &[u8; 16]) -> Self {
        Self(SoftwareAes::ccm(key))
    }

    /// Makes a token. `nonce` must be random and new each time.
    pub fn issue(&self, claims: &Claims, nonce: &[u8; 13]) -> Vec<u8> {
        let header = vec![(1.into(), 10.into()), (5.into(), nonce[..].into())];
        let header = Value::Map(header).to_vec();
        let text = write_claims(claims).to_vec();
        // The software cipher fails only above 64 KB.
        let data = self.0.encrypt(nonce, &aad(&header), &text);
        let data = data.unwrap_or_default();
        let empty = Value::Map(Vec::new());
        let parts = vec![Value::Bytes(header), empty, Value::Bytes(data)];
        let cose = Value::Tag(16, Value::Array(parts).into());
        Value::Tag(61, cose.into()).to_vec()
    }

    /// Decrypts a token. This does not check the time or the audience: [`Guard`] does.
    pub fn read(&self, token: &[u8]) -> Result<Claims, TokenError> {
        let value = Value::parse(token).map_err(|_| TokenError::NotAToken)?;
        let (header, data) = parts(&value).ok_or(TokenError::NotAToken)?;
        // Another form of the same token would have another hash, so it could not be revoked.
        if value.to_vec() != token {
            return Err(TokenError::NotAToken);
        }
        let text = self.decrypt(header, None, data)?;
        let claims = Value::parse(&text).ok().and_then(|v| read_claims(&v));
        claims.ok_or(TokenError::Claims)
    }

    fn decrypt(
        &self,
        header: &[u8],
        iv: Option<&[u8]>,
        data: &[u8],
    ) -> Result<Vec<u8>, TokenError> {
        let fields = Value::parse(header).map_err(|_| TokenError::NotAToken)?;
        let iv = iv.or_else(|| fields.get(5)?.as_bytes());
        let nonce = iv;
        // 2 is a list of fields that the reader must know.
        let known = fields.get(1) == Some(&10.into()) && fields.get(2).is_none();
        let nonce = nonce.filter(|_| known).ok_or(TokenError::NotAToken)?;
        let text = self.0.decrypt(nonce, &aad(header), data);
        text.ok_or(TokenError::NotAuthentic)
    }
}

/// The protected header and the encrypted claims.
fn parts(value: &Value) -> Option<(&[u8], &[u8])> {
    let Value::Tag(61, cose) = value else {
        return None;
    };
    let Value::Tag(16, cose) = &**cose else {
        return None;
    };
    match cose.as_array()? {
        [Value::Bytes(header), Value::Map(open), Value::Bytes(data)] if open.is_empty() => {
            Some((header, data))
        }
        _ => None,
    }
}

/// Enc_structure of COSE (RFC 9052 section 5.3).
fn aad(header: &[u8]) -> Vec<u8> {
    let empty: &[u8] = &[];
    Value::Array(vec!["Encrypt0".into(), header.into(), empty.into()]).to_vec()
}

fn write_claims(claims: &Claims) -> Value {
    let mut map: Vec<(Value, Value)> = Vec::new();
    let mut add = |key: i128, value: Option<Value>| {
        map.extend(value.map(|v| (Value::Int(key), v)));
    };
    let time = |t: u64| Value::Int(t.into());
    add(1, claims.issuer.as_deref().map(Value::from));
    add(3, claims.audience.as_deref().map(Value::from));
    add(4, Some(time(claims.expires)));
    add(5, claims.not_before.map(time));
    add(6, claims.issued.map(time));
    add(7, claims.id.as_deref().map(Value::from));
    add(
        CNF,
        Some(match &claims.key {
            TokenFor::New(material) => Value::Map(vec![(4.into(), material.to_value())]),
            TokenFor::Known(id) => Value::Map(vec![(3.into(), id[..].into())]),
        }),
    );
    add(SCOPE, Some(Value::Bytes(claims.rights.to_vec())));
    Value::Map(map)
}

/// The value of an optional field. `Err` if it is there but wrong.
fn field<'a, T>(
    map: &'a Value,
    key: i128,
    read: impl Fn(&'a Value) -> Option<T>,
) -> Result<Option<T>, ()> {
    map.get(key).map(|v| read(v).ok_or(())).transpose()
}

fn read_claims(map: &Value) -> Option<Claims> {
    let text = |key| field(map, key, |v| v.as_text().map(String::from)).ok();
    let time = |key| field(map, key, |v| u64::try_from(v.as_int()?).ok()).ok();
    // `exi` (40) would need a list of all old tokens.
    if map.get(40).is_some() || map.get(PROFILE).is_some_and(|p| *p != COAP_OSCORE.into()) {
        return None;
    }
    let cnf = map.get(CNF)?.as_map()?;
    let key = match cnf {
        [(Value::Int(4), material)] => TokenFor::New(Material::from_value(material)?),
        [(Value::Int(3), Value::Bytes(id))] => TokenFor::Known(id.clone()),
        _ => return None,
    };
    Some(Claims {
        issuer: text(1)?,
        audience: text(3)?,
        expires: time(4)??,
        not_before: time(5)?,
        issued: time(6)?,
        id: field(map, 7, |v| v.as_bytes().map(<[u8]>::to_vec)).ok()?,
        rights: Rights::parse(map.get(SCOPE)?.as_bytes()?)?,
        key,
    })
}

/// The name of a token on the list of revoked tokens (RFC 9770 section 4).
pub fn token_hash(token: &[u8]) -> Vec<u8> {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut hash = Sha256::new();
    for part in token.chunks(3) {
        let all = part.iter().fold(0, |n, b| n << 8 | usize::from(*b)) << (8 * (3 - part.len()));
        let letters = [18, 12, 6, 0].map(|shift| LETTERS[all >> shift & 63]);
        hash.update(&letters[..=part.len()]);
    }
    let mut out = vec![1];
    out.extend_from_slice(&hash.finalize());
    out
}

/// The list of revoked tokens as the authorization server sends it (RFC 9770 section 7), with
/// Content-Format 262.
pub fn write_revoked(hashes: &[Vec<u8>]) -> Vec<u8> {
    let all = hashes.iter().map(|h| h[..].into()).collect();
    Value::Map(vec![(0.into(), Value::Array(all))]).to_vec()
}

/// Reads the full list of revoked tokens.
pub fn read_revoked(payload: &[u8]) -> Option<Vec<Vec<u8>>> {
    let value = Value::parse(payload).ok()?;
    let all = value.get(0)?.as_array()?.iter();
    all.map(|h| h.as_bytes().map(<[u8]>::to_vec)).collect()
}

fn ace(code: Code, map: Vec<(Value, Value)>) -> Response {
    let payload = Value::Map(map).to_vec();
    Response::new(code)
        .option_uint(N::CONTENT_FORMAT, ACE_CBOR.into())
        .payload(&payload)
}

/// What a client asks from the authorization server. Send it encrypted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TokenRequest {
    pub audience: Option<String>,
    pub rights: Option<Rights>,
    /// To change the rights of a login: the ID of its [`Material`].
    pub known: Option<Vec<u8>>,
}

impl TokenRequest {
    /// `None`: answer with [`TokenRequest::refusal`] and the error 1.
    pub fn parse(payload: &[u8]) -> Option<Self> {
        let map = Value::parse(payload).ok()?;
        map.as_map()?;
        // Only `client_credentials`, which is also the default.
        if map.get(33).is_some_and(|grant| *grant != 2.into()) {
            return None;
        }
        let known = |v: &Value| match v.as_map()? {
            [(Value::Int(3), Value::Bytes(id))] => Some(id.clone()),
            _ => None,
        };
        Some(Self {
            audience: field(&map, AUDIENCE, |v| v.as_text().map(String::from)).ok()?,
            rights: field(&map, SCOPE, |v| Rights::parse(v.as_bytes()?)).ok()?,
            known: field(&map, REQ_CNF, known).ok()?,
        })
    }

    /// The payload of a POST to the authorization server.
    pub fn to_vec(&self) -> Vec<u8> {
        let mut map = Vec::new();
        if let Some(id) = &self.known {
            let known = Value::Map(vec![(3.into(), id[..].into())]);
            map.push((REQ_CNF.into(), known));
        }
        map.extend(
            self.audience
                .as_deref()
                .map(|a| (AUDIENCE.into(), a.into())),
        );
        let rights = self.rights.as_ref();
        map.extend(rights.map(|r| (SCOPE.into(), Value::Bytes(r.to_vec()))));
        Value::Map(map).to_vec()
    }

    /// The answer to a client that gets no token. `error` is from RFC 9200 table 3, for example 1
    /// (`invalid_request`), 4 (`unauthorized_client`) or 6 (`invalid_scope`).
    pub fn refusal(error: u8) -> Response {
        let map = vec![(30.into(), Value::Int(error.into()))];
        ace(Code::BAD_REQUEST, map)
    }
}

/// What the authorization server gives to a client. Send it encrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub token: Vec<u8>,
    /// Seconds.
    pub expires_in: Option<u32>,
    /// `None` if the token only changes the rights of a login.
    pub material: Option<Material>,
}

impl Grant {
    pub fn response(&self) -> Response {
        let mut map = vec![(TOKEN.into(), self.token[..].into())];
        map.extend(
            self.expires_in
                .map(|s| (EXPIRES_IN.into(), Value::Int(s.into()))),
        );
        let cnf = |m: &Material| Value::Map(vec![(4.into(), m.to_value())]);
        map.extend(self.material.as_ref().map(|m| (CNF.into(), cnf(m))));
        map.push((PROFILE.into(), COAP_OSCORE.into()));
        ace(Code::CREATED, map)
    }

    pub fn parse(payload: &[u8]) -> Option<Self> {
        let map = Value::parse(payload).ok()?;
        if map.get(PROFILE).is_some_and(|p| *p != COAP_OSCORE.into()) {
            return None;
        }
        Some(Self {
            token: map.get(TOKEN)?.as_bytes()?.to_vec(),
            expires_in: field(&map, EXPIRES_IN, |v| u32::try_from(v.as_int()?).ok()).ok()?,
            material: field(&map, CNF, |v| Material::from_value(v.get(4)?)).ok()?,
        })
    }
}

fn login_message(map: Vec<(Value, Value)>) -> Message {
    Message::new(Type::Confirmable, Code::POST, 0)
        .option(N::URI_PATH, b"authz-info")
        .option_uint(N::CONTENT_FORMAT, ACE_CBOR.into())
        .payload(&Value::Map(map).to_vec())
}

/// The client side of a login. A client can log in again with the same grant, for example after a
/// restart, but with a new `Login` and a new random number.
#[derive(Debug, Clone)]
pub struct Login {
    token: Vec<u8>,
    material: Material,
    id: Vec<u8>,
    nonce: [u8; 8],
}

impl Login {
    /// `id` is at most 7 bytes, and different for each server of this client. `None` if it is
    /// longer, or if the grant has no key material.
    pub fn new(grant: &Grant, id: &[u8], random: [u8; 8]) -> Option<Self> {
        Some(Self {
            token: grant.token.clone(),
            material: grant.material.clone().filter(|_| id.len() <= 7)?,
            id: id.into(),
            nonce: random,
        })
    }

    /// Send this without encryption.
    pub fn request(&self) -> Message {
        login_message(vec![
            (TOKEN.into(), self.token[..].into()),
            (NONCE1.into(), self.nonce[..].into()),
            (CLIENT_ID.into(), self.id[..].into()),
        ])
    }

    /// The keys for the device. Only a correct encrypted response proves that it is the right one.
    pub fn finish(self, response: &Response) -> Result<Context, OscoreError> {
        let map = Value::parse(&response.payload).ok();
        let map = map.filter(|_| response.code == Code::CREATED);
        let map = map.ok_or(OscoreError::InvalidContent)?;
        let bytes = |key| map.get(key).and_then(Value::as_bytes);
        let (Some(nonce), Some(id)) = (bytes(NONCE2), bytes(SERVER_ID)) else {
            return Err(OscoreError::InvalidContent);
        };
        self.material.context(&self.nonce, nonce, id, &self.id)
    }

    /// Changes the rights of a login. Encrypt this with its context.
    pub fn update(token: &[u8]) -> Message {
        login_message(vec![(TOKEN.into(), token.into())])
    }
}

/// How a [`Guard`] works.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The name of this device in the tokens.
    pub audience: String,
    /// The name of the authorization server. If it is set, a token with another name is refused.
    pub issuer: Option<String>,
    /// The address where a client gets a token, for the answer to a client without one.
    pub token_address: Option<String>,
    /// What each client with a token can do.
    pub public: Rights,
    pub max_logins: usize,
    /// How many revoked tokens the device remembers.
    pub max_revoked: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            audience: String::new(),
            issuer: None,
            token_address: None,
            public: Rights::default(),
            max_logins: 100,
            max_revoked: 1_000,
        }
    }
}

struct Entry {
    number: u64,
    /// The ID that the client writes in its requests.
    id: [u8; 2],
    material: Vec<u8>,
    hash: Vec<u8>,
    expires: u64,
    rights: Rights,
    created: Vec<(Target, u64)>,
    context: Context,
    /// The client sent a correct encrypted request.
    proven: bool,
}

/// An accepted request. Keep it for [`Guard::seal`], and for all notifications.
#[derive(Debug)]
pub struct Access {
    login: u64,
    binding: Binding,
    created: u64,
}

impl Access {
    /// The number of the login. It never comes again.
    pub fn login(&self) -> u64 {
        self.login
    }
}

/// The device side: tokens, keys and rights of all clients.
///
/// The logins are only in memory. After a restart, a client gets a 4.01, logs in again with the
/// same token, and both sides have new keys. So this needs no permanent memory.
pub struct Guard {
    settings: Settings,
    key: TokenKey,
    logins: Vec<Entry>,
    revoked: VecDeque<Vec<u8>>,
    next: u64,
}

impl core::fmt::Debug for Guard {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Guard")
            .field("settings", &self.settings)
            .field("logins", &self.logins.len())
            .finish_non_exhaustive()
    }
}

impl Guard {
    pub fn new(settings: Settings, key: TokenKey) -> Self {
        Self {
            settings,
            key,
            logins: Vec::new(),
            revoked: VecDeque::new(),
            next: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.logins.len()
    }

    pub fn is_empty(&self) -> bool {
        self.logins.is_empty()
    }

    /// The answer to a client without a valid token (RFC 9200 section 5.3).
    pub fn unauthorized(&self) -> Response {
        let mut map = Vec::new();
        let address = self.settings.token_address.as_deref();
        map.extend(address.map(|a| (1.into(), a.into())));
        map.push((AUDIENCE.into(), self.settings.audience.as_str().into()));
        ace(Code::UNAUTHORIZED, map).option_uint(N::MAX_AGE, 0)
    }

    fn check(&self, token: &[u8], unix: u64) -> Result<Claims, Response> {
        let claims = self.key.read(token).map_err(|e| match e {
            TokenError::NotAuthentic => self.unauthorized(),
            _ => Response::error(Code::BAD_REQUEST, "not a correct token"),
        })?;
        let issuer = claims.issuer.as_ref().zip(self.settings.issuer.as_ref());
        if issuer.is_some_and(|(a, b)| a != b)
            || claims.expires <= unix
            || claims.not_before.is_some_and(|t| t > unix)
            || self.revoked.contains(&token_hash(token))
        {
            return Err(self.unauthorized());
        }
        if claims.audience.as_deref() != Some(&self.settings.audience) {
            let text = "the token is for another device";
            return Err(Response::error(Code::FORBIDDEN, text));
        }
        Ok(claims)
    }

    /// Answers a request for `/authz-info` that is not encrypted. `random` must be new each time.
    /// `unix` is the time in seconds since 1970.
    pub fn login(&mut self, request: &Request, random: [u8; 8], unix: u64) -> Response {
        self.try_login(request, random, unix).unwrap_or_else(|r| r)
    }

    fn try_login(
        &mut self,
        request: &Request,
        random: [u8; 8],
        unix: u64,
    ) -> Result<Response, Response> {
        let bad = |text| Response::error(Code::BAD_REQUEST, text);
        if request.method != Code::POST {
            return Err(Response::new(Code::METHOD_NOT_ALLOWED));
        }
        let format = request.option_uint(N::CONTENT_FORMAT);
        if format.is_some_and(|f| f != ACE_CBOR.into()) {
            return Err(Response::new(Code::UNSUPPORTED_CONTENT_FORMAT));
        }
        let map = Value::parse(&request.payload).map_err(|_| bad("not CBOR"))?;
        let bytes = |key| map.get(key).and_then(Value::as_bytes);
        let token = bytes(TOKEN).ok_or_else(|| bad("no token"))?;
        let claims = self.check(token, unix)?;
        let (Some(nonce), Some(client)) = (bytes(NONCE1), bytes(CLIENT_ID)) else {
            return Err(bad("nonce1 and ace_client_recipientid are necessary"));
        };
        // An attacker chooses it, so a long one must cost nothing.
        if nonce.len() > 64 {
            return Err(bad("nonce1 is too long"));
        }
        let TokenFor::New(material) = claims.key else {
            return Err(bad("the token has no key"));
        };
        self.poll(unix);

        // Everybody can repeat a token that they saw, so this must not end a login that works.
        let open = |e: &Entry| !e.proven && e.material == material.id;
        while self.logins.iter().filter(|e| open(e)).count() >= MAX_OPEN_LOGINS {
            let oldest = self.logins.iter().position(open);
            oldest.map(|i| self.logins.remove(i));
        }
        if self.logins.len() >= self.settings.max_logins {
            let Some(oldest) = self.logins.iter().position(|e| !e.proven) else {
                let r = Response::error(Code::SERVICE_UNAVAILABLE, "too many clients");
                return Err(r.option_uint(N::MAX_AGE, 60));
            };
            self.logins.remove(oldest);
        }
        let mut id = [0; 2];
        for n in 0..=u16::MAX {
            id = (self.next as u16).wrapping_add(n).to_be_bytes();
            if id != client && self.logins.iter().all(|e| e.id != id) {
                break;
            }
        }
        let context = material.context(nonce, &random, client, &id);
        let context = context.map_err(|_| bad("not a possible ID"))?;
        let number = self.next;
        self.next += 1;
        self.logins.push(Entry {
            number,
            id,
            material: material.id.clone(),
            hash: token_hash(token),
            expires: claims.expires,
            rights: claims.rights,
            created: Vec::new(),
            context,
            proven: false,
        });
        let map = vec![
            (NONCE2.into(), random[..].into()),
            (SERVER_ID.into(), id[..].into()),
        ];
        Ok(ace(Code::CREATED, map))
    }

    /// Decrypts a request and checks the rights of the client.
    ///
    /// Send the response in `Err` as it is: a refusal, or the answer to a change of the rights.
    /// Add option 9 to [`Policy::recognize`].
    pub fn open(
        &mut self,
        request: &Request,
        policy: &Policy,
        unix: u64,
    ) -> Result<(Request, Access), Response> {
        self.poll(unix);
        let option = request.option(N::OSCORE);
        let at = option.and_then(|o| self.logins.iter().position(|e| e.context.matches(o)));
        let mut at = at.ok_or_else(|| self.unauthorized())?;
        let (inner, mut binding) = self.logins[at].context.open(request, policy)?;
        if !self.logins[at].proven {
            // Now it is certain that the client has the key: its other logins end.
            let (number, material) = (self.logins[at].number, self.logins[at].material.clone());
            self.logins
                .retain(|e| e.number == number || e.material != material);
            at = self
                .logins
                .iter()
                .position(|e| e.number == number)
                .unwrap_or(0);
            self.logins[at].proven = true;
        }

        let target = target_of(&inner.options, N::URI_PATH, N::URI_QUERY);
        if target == (vec![b"authz-info".to_vec()], Vec::new()) {
            let response = self.change_rights(at, &inner, unix);
            return Err(self.logins[at].context.seal(&mut binding, &response));
        }
        let entry = &mut self.logins[at];
        let created = entry.created.iter().filter(|(t, _)| *t == target);
        let created = created.map(|(_, methods)| *methods);
        let all: Vec<u64> = entry
            .rights
            .methods(&target)
            .into_iter()
            .chain(self.settings.public.methods(&target))
            .chain(created)
            .collect();
        let methods = all.iter().fold(0, |a, b| a | b);
        if methods & method_bit(inner.method) == 0 {
            let code = match all.is_empty() {
                true => Code::FORBIDDEN,
                false => Code::METHOD_NOT_ALLOWED,
            };
            let refusal = Response::error(code, "the token does not permit this");
            return Err(entry.context.seal(&mut binding, &refusal));
        }
        let access = Access {
            login: entry.number,
            binding,
            created: methods >> 32,
        };
        Ok((inner, access))
    }

    /// RFC 9203 section 4.2: a new token for a client that is logged in.
    fn change_rights(&mut self, at: usize, request: &Request, unix: u64) -> Response {
        if request.method != Code::POST {
            return Response::new(Code::METHOD_NOT_ALLOWED);
        }
        let map = Value::parse(&request.payload).ok();
        let token = map.as_ref().and_then(|m| m.get(TOKEN)?.as_bytes());
        let claims = token.and_then(|t| Some((t, self.check(t, unix).ok()?)));
        let entry = &mut self.logins[at];
        match claims {
            Some((token, claims)) if claims.key == TokenFor::Known(entry.material.clone()) => {
                entry.hash = token_hash(token);
                entry.expires = claims.expires;
                entry.rights = claims.rights;
                entry.created.clear();
                Response::new(Code::CREATED)
            }
            _ => Response::new(Code::UNAUTHORIZED),
        }
    }

    /// Encrypts a response or a notification. When the login is over, this is a 4.01, which also
    /// ends an observation.
    pub fn seal(&mut self, access: &mut Access, response: &Response, unix: u64) -> Response {
        self.poll(unix);
        let Some(entry) = self.logins.iter_mut().find(|e| e.number == access.login) else {
            return self.unauthorized();
        };
        if access.created != 0 && response.code == Code::CREATED {
            let target = target_of(&response.options, N::LOCATION_PATH, N::LOCATION_QUERY);
            entry.created.retain(|(t, _)| *t != target);
            if entry.created.len() >= MAX_CREATED {
                entry.created.remove(0);
            }
            entry.created.push((target, access.created));
        }
        entry.context.seal(&mut access.binding, response)
    }

    /// Ends the logins with these tokens, and refuses the tokens from now on. Give it the list that
    /// the device observes at the authorization server, see [`read_revoked`]. `true` if a login
    /// ended: then send a notification to all observers, so that [`Self::seal`] can end theirs.
    pub fn revoke(&mut self, hashes: &[Vec<u8>]) -> bool {
        for hash in hashes {
            // At the end: those of the newest list are the last ones to forget.
            self.revoked.retain(|h| h != hash);
            self.revoked.push_back(hash.clone());
        }
        let before = self.logins.len();
        self.logins.retain(|e| !self.revoked.contains(&e.hash));
        let extra = self.revoked.len().saturating_sub(self.settings.max_revoked);
        self.revoked.drain(..extra);
        self.logins.len() < before
    }

    /// The time in seconds when the next login ends.
    pub fn next_deadline(&self) -> Option<u64> {
        self.logins.iter().map(|e| e.expires).min()
    }

    /// Ends logins with old tokens. `true`: as for [`Self::revoke`].
    pub fn poll(&mut self, unix: u64) -> bool {
        let before = self.logins.len();
        self.logins.retain(|e| e.expires > unix);
        self.logins.len() < before
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    /// RFC 8392 appendix A.5, with the key of A.2.1.
    #[test]
    fn token_of_rfc_8392() {
        let token = hex!(
            "d08343a1010aa2044c53796d6d6574726963313238054d99a0d7846e762c49ff
             e8a63e0b5858b918a11fd81e438b7f973d9e2e119bcb22424ba0f38a80f27562
             f400ee1d0d6c0fdb559c02421fd384fc2ebe22d7071378b0ea7428fff157444d
             45f7e6afcda1aae5f6495830c58627087fc5b4974f319a8707a635dd643b"
        );
        let claims = hex!(
            "a70175636f61703a2f2f61732e6578616d706c652e636f6d02656572696b7703
             7818636f61703a2f2f6c696768742e6578616d706c652e636f6d041a5612aeb0
             051a5610d9f0061a5610d9f007420b71"
        );
        let key = TokenKey::new(&hex!("231f4c4d4d3051fdc2ec0a3851d5b383"));
        let Value::Tag(16, cose) = Value::parse(&token).unwrap() else {
            panic!();
        };
        let [header, open, data] = cose.as_array().unwrap() else {
            panic!();
        };
        let (header, data) = (header.as_bytes().unwrap(), data.as_bytes().unwrap());
        let iv = open.get(5).unwrap().as_bytes();
        assert_eq!(key.decrypt(header, iv, data).unwrap(), claims);
        // The same token, without the form that RFC 9770 requires.
        assert_eq!(key.read(&token), Err(TokenError::NotAToken));
    }
}
