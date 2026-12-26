use pyo3::prelude::*;

#[pyclass(name = "Engine")]
struct PyEngine(crate::Engine);

#[pymethods]
impl PyEngine {
    #[new]
    fn new() -> Self {
        PyEngine(crate::Engine::default())
    }
    /// One JSON request in, one JSON answer out.
    fn call(&mut self, py: Python<'_>, request: &str) -> String {
        py.detach(|| self.0.call_text(request))
    }
}

#[pyfunction]
fn cli(py: Python<'_>, args: Vec<String>) -> i32 {
    py.detach(|| crate::cli::run(&args, &mut crate::native::Native))
}

#[pymodule]
fn _engine(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyEngine>()?;
    m.add_function(wrap_pyfunction!(cli, m)?)?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))
}
