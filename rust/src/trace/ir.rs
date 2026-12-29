//! One small language that JavaScript, Python, PHP, Java, Ruby, Go and C# are all turned into, so that
//! following a value only has to be written once (see engine.rs).

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lang { Js, Py, Php, Java, Ruby, Go, Cs }

#[derive(Debug)]
pub struct Expr { pub k: K, pub line: u32 }

#[derive(Debug)]
pub struct Arg { pub name: Option<String>, pub e: Expr }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op { Eq, Ne, In, NotIn, Lt, Gt, Le, Ge, Other }

#[derive(Debug)]
pub enum K {
    Str(String), Num(f64), Bool(bool), Null, Regex(String),
    Var(String),
    /// A named constant from elsewhere: `TABLE`, `Config::PATH`. Not something a visitor sets.
    Const(String),
    Member(Box<Expr>, String), Index(Box<Expr>, Box<Expr>),
    Call(Box<Expr>, Vec<Arg>), New(String, Vec<Arg>),
    /// Text put together from pieces: `a + b`, a template, an f-string, a format call.
    Join(Vec<Expr>),
    Math(char, Box<Expr>, Box<Expr>), Cmp(Op, Box<Expr>, Box<Expr>),
    Not(Box<Expr>), And(Box<Expr>, Box<Expr>), Or(Box<Expr>, Box<Expr>), If(Box<Expr>, Box<Expr>, Box<Expr>),
    List(Vec<Expr>), Dict(Vec<(Option<String>, Expr)>),
    Func(usize),
    /// `(int) x` and friends make a number; a declared type says what an unknown value is.
    ToNum(Box<Expr>), Typed(String, Box<Expr>),
    /// target, value, whether it adds to what was there
    Set(Box<Expr>, Box<Expr>, bool),
    Shell(Box<Expr>), Include(Box<Expr>), Stop(Vec<Expr>),
    Many(Vec<Expr>), Unknown,
}

#[derive(Debug)]
pub enum S {
    Do(Expr),
    If(Expr, Vec<S>, Vec<S>),
    Each(Expr, Expr, Vec<S>),
    While(Expr, Vec<S>),
    Return(Option<Expr>, u32),
    Stop(Option<Expr>),
    /// break or continue: what is known here is still known after the loop
    Break,
    Echo(Vec<Expr>, u32),
    Block(Vec<S>),
    Try(Vec<S>, Vec<Vec<S>>, Vec<S>),
    Switch(Expr, Vec<(Vec<Expr>, Vec<S>)>),
    Func(usize),
}

#[derive(Debug, Default)]
pub struct Param {
    pub name: String,
    /// `{ query, body: b }` as (field, local name)
    pub fields: Vec<(String, String)>,
    pub ty: String,
    pub notes: String,
    pub rest: bool,
}

#[derive(Debug)]
pub struct Func {
    pub name: String,
    pub class: String,
    pub params: Vec<Param>,
    pub body: Vec<S>,
    pub line: u32,
    /// Decorators, annotations and attributes, as written.
    pub notes: String,
    /// Declared inside another function.
    pub inner: bool,
}

#[derive(Debug)]
pub struct Import { pub local: String, pub from: String, pub name: String }

#[derive(Debug)]
pub struct Module {
    pub rel: String,
    pub lang: Lang,
    pub body: Vec<S>,
    pub funcs: Vec<Func>,
    pub imports: Vec<Import>,
    pub classes: Vec<(String, String)>,
}

pub fn e(k: K, line: u32) -> Expr { Expr { k, line } }
pub fn b(x: Expr) -> Box<Expr> { Box::new(x) }

/// `req.query.id`, `request.args.get()`: a readable name for an expression, if it has one.
pub fn path(x: &Expr) -> Option<String> {
    match &x.k {
        K::Var(v) | K::Const(v) => Some(v.clone()),
        K::Member(o, m) => Some(format!("{}.{m}", path(o)?)),
        K::Index(o, i) => Some(match &i.k { K::Str(s) if s.len() < 60 => format!("{}.{s}", path(o)?), _ => format!("{}.[]", path(o)?) }),
        K::Call(c, _) => Some(format!("{}()", path(c)?)),
        K::New(c, _) => Some(format!("{c}()")),
        K::Typed(_, v) | K::ToNum(v) => path(v),
        _ => None,
    }
}
