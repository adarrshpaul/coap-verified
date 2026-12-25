//! Translates between JavaScript values and [`Value`].

use coap_verified::cbor::{Value, MAX_DEPTH};
use coap_verified_shared as shared;
use js_sys::{Array, BigInt, Error, Map, Object, Reflect, Symbol, Uint8Array};
use wasm_bindgen::prelude::*;

/// The largest whole number that a JavaScript number has exactly.
const SAFE: i128 = (1 << 53) - 1;

fn refused(text: &str) -> JsValue {
    js_sys::TypeError::new(text).into()
}

/// A CBOR tag is an object with this property and a `value`.
fn tag() -> JsValue {
    Symbol::for_("coap-verified.tag").into()
}

fn to_js(value: Value) -> Result<JsValue, JsValue> {
    Ok(match value {
        Value::Int(n) if n.abs() <= SAFE => (n as f64).into(),
        Value::Int(n) => BigInt::from(n).into(),
        Value::Bytes(b) => Uint8Array::from(&b[..]).into(),
        Value::Text(t) => t.into(),
        Value::Array(a) => {
            let out = Array::new();
            for item in a {
                out.push(&to_js(item)?);
            }
            out.into()
        }
        // Without a prototype, the key `__proto__` is a key as each other one.
        Value::Map(m) if m.iter().all(|(k, _)| k.as_text().is_some()) => {
            let out: Object = Object::create(JsValue::NULL.unchecked_ref());
            for (k, v) in m {
                Reflect::set(&out, &to_js(k)?, &to_js(v)?)?;
            }
            out.into()
        }
        Value::Map(m) => {
            let out = Map::new();
            let size = m.len();
            for (k, v) in m {
                out.set(&to_js(k)?, &to_js(v)?);
            }
            // 1 and 1.0 are one key in JavaScript.
            if out.size() as usize != size {
                return Err(refused("JavaScript cannot tell two keys of this map apart"));
            }
            out.into()
        }
        Value::Tag(n, v) => {
            let out = Object::new();
            Reflect::set(&out, &tag(), &to_js(Value::Int(n.into()))?)?;
            Reflect::set(&out, &"value".into(), &to_js(*v)?)?;
            out.into()
        }
        Value::Bool(b) => b.into(),
        Value::Null => JsValue::NULL,
        Value::Simple(23) => JsValue::UNDEFINED,
        Value::Simple(_) => return Err(refused("an unknown simple value")),
        Value::Float(x) => x.into(),
    })
}

fn from_js(value: &JsValue, depth: usize) -> Result<Value, JsValue> {
    // Also stops at an object that contains itself.
    // The list of arguments is one level more.
    if depth > MAX_DEPTH + 1 {
        return Err(refused("too many levels"));
    }
    let next = |v: &JsValue| from_js(v, depth + 1);
    if value.is_null() {
        return Ok(Value::Null);
    }
    if value.is_undefined() {
        return Ok(Value::Simple(23));
    }
    if let Some(b) = value.as_bool() {
        return Ok(Value::Bool(b));
    }
    if let Some(x) = value.as_f64() {
        let whole =
            x.fract() == 0.0 && x.abs() <= SAFE as f64 && !(x == 0.0 && x.is_sign_negative());
        return Ok(match whole {
            true => Value::Int(x as i128),
            false => Value::Float(x),
        });
    }
    if let Some(t) = value.as_string() {
        return Ok(Value::Text(t));
    }
    if let Some(n) = value.dyn_ref::<BigInt>() {
        let n = i128::try_from(n.clone()).ok();
        let n = n.filter(|n| (-(1 << 64)..1 << 64).contains(n));
        return n
            .map(Value::Int)
            .ok_or_else(|| refused("the number is too large"));
    }
    if let Some(b) = value.dyn_ref::<Uint8Array>() {
        return Ok(Value::Bytes(b.to_vec()));
    }
    if Array::is_array(value) {
        let all = value.unchecked_ref::<Array>().iter();
        return all
            .map(|v| next(&v))
            .collect::<Result<_, _>>()
            .map(Value::Array);
    }
    if let Some(m) = value.dyn_ref::<Map>() {
        let mut out = Vec::new();
        for pair in m.entries() {
            let pair: Array = pair?.unchecked_into();
            out.push((next(&pair.get(0))?, next(&pair.get(1))?));
        }
        return Ok(Value::Map(out));
    }
    if value.is_object() && !value.is_function() {
        let n = Reflect::get(value, &tag())?;
        if !n.is_undefined() {
            let n = next(&n)?.as_int().and_then(|n| u64::try_from(n).ok());
            let n = n.ok_or_else(|| refused("a tag is a positive whole number"))?;
            let content = next(&Reflect::get(value, &"value".into())?)?;
            return Ok(Value::Tag(n, Box::new(content)));
        }
        // A Date or a class of the user has no obvious form.
        let prototype = Reflect::get_prototype_of(value)?;
        let plain =
            prototype.is_null() || Reflect::get_prototype_of(&prototype).is_ok_and(|p| p.is_null());
        if plain {
            let mut out = Vec::new();
            for key in Object::keys(value.unchecked_ref::<Object>()).iter() {
                let v = Reflect::get(value, &key)?;
                // An optional field that is not there.
                if !v.is_undefined() {
                    out.push((next(&key)?, next(&v)?));
                }
            }
            return Ok(Value::Map(out));
        }
    }
    Err(refused("this kind of value has no CBOR form"))
}

fn failed(e: shared::Error) -> JsValue {
    let error = Error::new(&e.text);
    if let Some(code) = e.code {
        // A new object has no reason to refuse it.
        let _ = Reflect::set(&error, &"code".into(), &code.into());
    }
    error.into()
}

/// See `coap_verified_shared::call`.
#[wasm_bindgen]
pub fn call(name: &str, args: &Array) -> Result<JsValue, JsValue> {
    to_js(shared::call(name, from_js(args, 0)?).map_err(failed)?)
}

/// See `coap_verified_shared::Handle`.
#[wasm_bindgen]
pub struct Handle(shared::Handle);

#[wasm_bindgen]
impl Handle {
    #[wasm_bindgen(constructor)]
    pub fn new(kind: &str, args: &Array) -> Result<Handle, JsValue> {
        let handle = shared::Handle::new(kind, from_js(args, 0)?);
        handle.map(Self).map_err(failed)
    }

    pub fn call(&mut self, name: &str, args: &Array) -> Result<JsValue, JsValue> {
        to_js(self.0.call(name, from_js(args, 0)?).map_err(failed)?)
    }
}
