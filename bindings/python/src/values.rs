//! Translates between Python values and [`Value`].

use coap_verified::cbor::{Value, MAX_DEPTH};
use coap_verified_shared as shared;
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{
    PyBool, PyByteArray, PyBytes, PyDict, PyFloat, PyInt, PyList, PyMemoryView, PyString, PyTuple,
};

/// A CBOR tag, for example `Tag(1, 1800000000)` for a time.
#[pyclass(frozen, get_all, module = "coap_verified.cbor")]
pub struct Tag {
    tag: u64,
    value: Py<PyAny>,
}

#[pymethods]
impl Tag {
    #[new]
    fn new(tag: u64, value: Py<PyAny>) -> Self {
        Self { tag, value }
    }

    fn __eq__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> PyResult<bool> {
        let Ok(other) = other.cast::<Self>() else {
            return Ok(false);
        };
        let other = other.get();
        Ok(self.tag == other.tag && self.value.bind(py).eq(&other.value)?)
    }

    fn __hash__(&self, py: Python<'_>) -> PyResult<isize> {
        (self.tag, &self.value).into_pyobject(py)?.hash()
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "Tag({}, {})",
            self.tag,
            self.value.bind(py).repr()?
        ))
    }
}

/// `key`: a list becomes a tuple, because a key must not change.
fn to_py<'py>(py: Python<'py>, value: Value, key: bool) -> PyResult<Bound<'py, PyAny>> {
    Ok(match value {
        Value::Int(n) => n.into_pyobject(py)?.into_any(),
        Value::Bytes(b) => PyBytes::new(py, &b).into_any(),
        Value::Text(t) => PyString::new(py, &t).into_any(),
        Value::Array(a) => {
            let all = a.into_iter().map(|v| to_py(py, v, key));
            let all = all.collect::<PyResult<Vec<_>>>()?;
            match key {
                true => PyTuple::new(py, all)?.into_any(),
                false => PyList::new(py, all)?.into_any(),
            }
        }
        Value::Map(_) if key => {
            return Err(failed(py, shared::bad_request("a map is a key of a map")))
        }
        Value::Map(m) => {
            let (out, size) = (PyDict::new(py), m.len());
            for (k, v) in m {
                out.set_item(to_py(py, k, true)?, to_py(py, v, false)?)?;
            }
            // 1, 1.0 and True are one key in Python.
            if out.len() != size {
                let text = "Python cannot tell two keys of this map apart";
                return Err(failed(py, shared::bad_request(text)));
            }
            out.into_any()
        }
        Value::Tag(tag, v) => {
            let value = to_py(py, *v, key)?.unbind();
            Bound::new(py, Tag { tag, value })?.into_any()
        }
        Value::Bool(b) => PyBool::new(py, b).to_owned().into_any(),
        Value::Null | Value::Simple(23) => py.None().into_bound(py),
        Value::Simple(_) => return Err(failed(py, shared::bad_request("an unknown simple value"))),
        Value::Float(x) => PyFloat::new(py, x).into_any(),
    })
}

fn from_py(value: &Bound<'_, PyAny>, depth: usize) -> PyResult<Value> {
    // Also stops at a list that contains itself.
    // The list of arguments is one level more.
    if depth > MAX_DEPTH + 1 {
        return Err(PyValueError::new_err("too many levels"));
    }
    let next = |v: &Bound<'_, PyAny>| from_py(v, depth + 1);
    if value.is_none() {
        return Ok(Value::Null);
    }
    // In Python, a bool is also an int, so it must be first.
    if let Ok(b) = value.cast::<PyBool>() {
        return Ok(Value::Bool(b.is_true()));
    }
    if value.is_instance_of::<PyInt>() {
        let n = value.extract::<i128>().ok();
        let n = n.filter(|n| (-(1 << 64)..1 << 64).contains(n));
        let n = n.ok_or_else(|| PyValueError::new_err("the number is too large"))?;
        return Ok(Value::Int(n));
    }
    if let Ok(x) = value.cast::<PyFloat>() {
        return Ok(Value::Float(x.value()));
    }
    if let Ok(t) = value.cast::<PyString>() {
        return Ok(Value::Text(t.extract()?));
    }
    if let Ok(b) = value.cast::<PyBytes>() {
        return Ok(Value::Bytes(b.as_bytes().into()));
    }
    if value.is_instance_of::<PyByteArray>() || value.is_instance_of::<PyMemoryView>() {
        let copy = value.py().get_type::<PyBytes>().call1((value,))?;
        return Ok(Value::Bytes(copy.extract()?));
    }
    if value.is_instance_of::<PyList>() || value.is_instance_of::<PyTuple>() {
        let all = value.try_iter()?.map(|v| next(&v?));
        return all.collect::<PyResult<_>>().map(Value::Array);
    }
    if let Ok(d) = value.cast::<PyDict>() {
        let all = d.items().into_iter().map(|pair| {
            let (k, v): (Bound<'_, PyAny>, Bound<'_, PyAny>) = pair.extract()?;
            Ok((next(&k)?, next(&v)?))
        });
        return all.collect::<PyResult<_>>().map(Value::Map);
    }
    if let Ok(tag) = value.cast::<Tag>() {
        let tag = tag.get();
        let content = next(tag.value.bind(value.py()))?;
        return Ok(Value::Tag(tag.tag, Box::new(content)));
    }
    let name = value.get_type().name()?;
    Err(PyTypeError::new_err(format!("{name} has no CBOR form")))
}

fn failed(py: Python<'_>, e: shared::Error) -> PyErr {
    let error = PyValueError::new_err(e.text);
    // The exception is new, so nothing can refuse the attribute.
    let _ = error.value(py).setattr("code", e.code);
    error
}

/// See `coap_verified_shared::call`.
#[pyfunction]
#[pyo3(signature = (name, *args))]
pub fn call<'py>(
    py: Python<'py>,
    name: &str,
    args: &Bound<'py, PyTuple>,
) -> PyResult<Bound<'py, PyAny>> {
    let result = shared::call(name, from_py(args, 0)?);
    to_py(py, result.map_err(|e| failed(py, e))?, false)
}

/// See `coap_verified_shared::Handle`.
#[pyclass]
pub struct Handle(shared::Handle);

#[pymethods]
impl Handle {
    #[new]
    #[pyo3(signature = (kind, *args))]
    fn new(py: Python<'_>, kind: &str, args: &Bound<'_, PyTuple>) -> PyResult<Self> {
        let handle = shared::Handle::new(kind, from_py(args, 0)?);
        handle.map(Self).map_err(|e| failed(py, e))
    }

    #[pyo3(signature = (name, *args))]
    fn call<'py>(
        &mut self,
        py: Python<'py>,
        name: &str,
        args: &Bound<'py, PyTuple>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let result = self.0.call(name, from_py(args, 0)?);
        to_py(py, result.map_err(|e| failed(py, e))?, false)
    }
}
