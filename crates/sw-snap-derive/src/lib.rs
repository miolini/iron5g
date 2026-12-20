//! `#[derive(Snap)]`: field-by-field save/load of plain-data structs and enums
//! (docs/snapshots.md, section 11). Because the generated code names every
//! field, adding a field to a derived type is automatically saved; the only
//! way to leave one out is an explicit, greppable `#[snap(skip)]`.
//!
//! Field attributes:
//! - `#[snap(skip)]`            not saved; `Default::default()` on load
//! - `#[snap(default = "expr")]` not saved; `expr` on load
//! - `#[snap(with = "path")]`   `path::save(&T, &mut Writer)` / `path::load(&mut Reader) -> SnapResult<T>`
//!
//! Enums are written as a `u8` variant index (`u16` above 255 variants).

use proc_macro::TokenStream;
use quote::{format_ident, quote};
use syn::{parse_macro_input, Data, DeriveInput, Fields, Ident, Index, Type};

enum Mode {
    Normal,
    Skip,
    Default(syn::Expr),
    With(syn::Path),
}

fn mode(attrs: &[syn::Attribute]) -> Mode {
    let mut m = Mode::Normal;
    for a in attrs.iter().filter(|a| a.path().is_ident("snap")) {
        let _ = a.parse_nested_meta(|meta| {
            if meta.path.is_ident("skip") {
                m = Mode::Skip;
            } else if meta.path.is_ident("default") {
                let s: syn::LitStr = meta.value()?.parse()?;
                m = Mode::Default(s.parse()?);
            } else if meta.path.is_ident("with") {
                let s: syn::LitStr = meta.value()?.parse()?;
                m = Mode::With(s.parse()?);
            }
            Ok(())
        });
    }
    m
}

fn save_expr(m: &Mode, access: proc_macro2::TokenStream, _ty: &Type) -> proc_macro2::TokenStream {
    match m {
        Mode::Normal => quote! { ::sw_core::snap::Snap::save(#access, __w); },
        Mode::Skip | Mode::Default(_) => quote! { let _ = #access; },
        Mode::With(p) => quote! { #p::save(#access, __w); },
    }
}

fn load_expr(m: &Mode, ty: &Type) -> proc_macro2::TokenStream {
    match m {
        Mode::Normal => quote! { <#ty as ::sw_core::snap::Snap>::load(__r)? },
        Mode::Skip => quote! { <#ty as ::core::default::Default>::default() },
        Mode::Default(e) => quote! { #e },
        Mode::With(p) => quote! { #p::load(__r)? },
    }
}

#[proc_macro_derive(Snap, attributes(snap))]
pub fn derive_snap(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    let name = &input.ident;
    let mut generics = input.generics.clone();
    for tp in generics.type_params_mut() {
        tp.bounds.push(syn::parse_quote!(::sw_core::snap::Snap));
    }
    let (ig, tg, wc) = generics.split_for_impl();

    let (save_body, load_body) = match &input.data {
        Data::Struct(s) => {
            let (sv, ld) = fields_code(&s.fields, quote! { self. }, None);
            let construct = construct(&s.fields, quote! { #name }, &ld);
            (sv, quote! { #construct })
        }
        Data::Enum(e) => {
            let wide = e.variants.len() > 255;
            let mut save_arms = Vec::new();
            let mut load_arms = Vec::new();
            for (i, v) in e.variants.iter().enumerate() {
                let vn = &v.ident;
                let idx = i as u16;
                let tag_save = if wide { quote! { __w.u16(#idx); } } else { let b = i as u8; quote! { __w.u8(#b); } };
                let (binds, sv_ld) = enum_fields(&v.fields);
                let (pat, save_fields) = (binds.0, sv_ld.0);
                save_arms.push(quote! { #name::#vn #pat => { #tag_save #save_fields } });
                let (_, ld) = fields_code(&v.fields, quote! {}, Some(()));
                let ctor = construct(&v.fields, quote! { #name::#vn }, &ld);
                let tagv = if wide { quote! { #idx } } else { let b = i as u8; quote! { #b } };
                load_arms.push(quote! { #tagv => { #ctor } });
            }
            let read_tag = if wide { quote! { __r.u16()? } } else { quote! { __r.u8()? } };
            let nm = name.to_string();
            (
                quote! { match self { #(#save_arms)* } },
                quote! {
                    let tag = #read_tag;
                    ::core::result::Result::Ok(match tag {
                        #(#load_arms)*
                        x => return ::core::result::Result::Err(::sw_core::snap::SnapError::Corrupt(format!("bad {} variant {}", #nm, x))),
                    })
                },
            )
        }
        Data::Union(_) => panic!("Snap cannot be derived for unions"),
    };
    let is_enum = matches!(input.data, Data::Enum(_));
    let load_wrapped = if is_enum { load_body } else { quote! { ::core::result::Result::Ok({ #load_body }) } };
    quote! {
        impl #ig ::sw_core::snap::Snap for #name #tg #wc {
            #[allow(unused_variables)]
            fn save(&self, __w: &mut ::sw_core::snap::Writer) { #save_body }
            #[allow(unused_variables, clippy::needless_late_init)]
            fn load(__r: &mut ::sw_core::snap::Reader) -> ::sw_core::snap::SnapResult<Self> { #load_wrapped }
        }
    }
    .into()
}

/// (save statements for a struct, per-field load lets)
fn fields_code(fields: &Fields, prefix: proc_macro2::TokenStream, _enum: Option<()>) -> (proc_macro2::TokenStream, Vec<(Ident, proc_macro2::TokenStream)>) {
    let mut save = proc_macro2::TokenStream::new();
    let mut lets = Vec::new();
    match fields {
        Fields::Named(n) => {
            for f in &n.named {
                let id = f.ident.as_ref().unwrap();
                let m = mode(&f.attrs);
                save.extend(save_expr(&m, quote! { &#prefix #id }, &f.ty));
                lets.push((id.clone(), load_expr(&m, &f.ty)));
            }
        }
        Fields::Unnamed(u) => {
            for (i, f) in u.unnamed.iter().enumerate() {
                let idx = Index::from(i);
                let m = mode(&f.attrs);
                save.extend(save_expr(&m, quote! { &#prefix #idx }, &f.ty));
                lets.push((format_ident!("f{}", i), load_expr(&m, &f.ty)));
            }
        }
        Fields::Unit => {}
    }
    (save, lets)
}

fn construct(fields: &Fields, path: proc_macro2::TokenStream, lets: &[(Ident, proc_macro2::TokenStream)]) -> proc_macro2::TokenStream {
    let decl = lets.iter().map(|(id, e)| quote! { let #id = #e; });
    let ids: Vec<_> = lets.iter().map(|(i, _)| i).collect();
    match fields {
        Fields::Named(_) => quote! { #(#decl)* #path { #(#ids),* } },
        Fields::Unnamed(_) => quote! { #(#decl)* #path ( #(#ids),* ) },
        Fields::Unit => quote! { #path },
    }
}

type EnumBinds = (proc_macro2::TokenStream,);
type EnumSaves = (proc_macro2::TokenStream,);

fn enum_fields(fields: &Fields) -> (EnumBinds, EnumSaves) {
    match fields {
        Fields::Named(n) => {
            let ids: Vec<_> = n.named.iter().map(|f| f.ident.clone().unwrap()).collect();
            let saves = n.named.iter().map(|f| {
                let id = f.ident.as_ref().unwrap();
                save_expr(&mode(&f.attrs), quote! { #id }, &f.ty)
            });
            ((quote! { { #(#ids),* } },), (quote! { #(#saves)* },))
        }
        Fields::Unnamed(u) => {
            let ids: Vec<_> = (0..u.unnamed.len()).map(|i| format_ident!("f{}", i)).collect();
            let saves = u.unnamed.iter().zip(&ids).map(|(f, id)| save_expr(&mode(&f.attrs), quote! { #id }, &f.ty));
            ((quote! { ( #(#ids),* ) },), (quote! { #(#saves)* },))
        }
        Fields::Unit => ((quote! {},), (quote! {},)),
    }
}
