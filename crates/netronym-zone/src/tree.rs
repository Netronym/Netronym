//! Domain name tree keyed by reversed labels.
//!
//! Derived from Technitium DNS Server `DnsServerCore/Dns/Trees/DomainTree.cs` and
//! `DnsServerCore/Dns/Trees/ZoneTree.cs`, which sit on top of TechnitiumLibrary
//! `TechnitiumLibrary.ByteTree/ByteTree.cs`. Each tree level is one label, children are kept in a
//! `BTreeMap` keyed by the lowercased label octets, and a node without a value but with children is
//! an empty non-terminal. Sibling order is therefore the RFC 4034 section 6.1 canonical order, so a
//! pre-order walk lists names canonically.
//!
//! Names are limited to `[a-z0-9-_/*]` at the boundaries (zone loading and request validation,
//! see [`netronym_proto::Name::is_valid_domain_name`]) rather than in the tree.

use std::collections::BTreeMap;

use netronym_proto::Name;

/// The wildcard label.
pub const WILDCARD: &[u8] = b"*";

/// One tree node: an optional value plus children keyed by lowercased label.
#[derive(Debug, Clone)]
pub struct Node<T> {
    value: Option<T>,
    children: BTreeMap<Box<[u8]>, Node<T>>,
}

impl<T> Default for Node<T> {
    fn default() -> Self {
        Node {
            value: None,
            children: BTreeMap::new(),
        }
    }
}

impl<T> Node<T> {
    pub fn value(&self) -> Option<&T> {
        self.value.as_ref()
    }

    pub fn value_mut(&mut self) -> Option<&mut T> {
        self.value.as_mut()
    }

    pub fn has_children(&self) -> bool {
        !self.children.is_empty()
    }

    /// The child for `label` (compared case-insensitively).
    pub fn child(&self, label: &[u8]) -> Option<&Node<T>> {
        if label.iter().any(u8::is_ascii_uppercase) {
            self.children.get(lower(label).as_ref())
        } else {
            self.children.get(label)
        }
    }

    /// The `*` child, if any.
    pub fn wildcard_child(&self) -> Option<&Node<T>> {
        self.children.get(WILDCARD)
    }

    /// Children in canonical order with their (lowercased) labels.
    pub fn children(&self) -> impl Iterator<Item = (&[u8], &Node<T>)> {
        self.children.iter().map(|(k, v)| (k.as_ref(), v))
    }

    fn is_empty(&self) -> bool {
        self.value.is_none() && self.children.is_empty()
    }
}

/// The nodes visited while walking a name from the root (see [`DomainTree::walk`]).
#[derive(Debug)]
pub struct Walk<'a, T> {
    /// `path[i]` is the node at depth `i` (the root is depth 0, a TLD is depth 1, ...).
    pub path: smallvec::SmallVec<[&'a Node<T>; 10]>,
    /// Label count of the walked name.
    pub target_depth: usize,
}

impl<'a, T> Walk<'a, T> {
    /// True when the node for the walked name itself exists (possibly as an empty non-terminal).
    pub fn reached(&self) -> bool {
        self.path.len() == self.target_depth + 1
    }

    /// The deepest existing node on the path: the closest encloser (RFC 4592 section 3.3.1) when
    /// the name itself does not exist.
    pub fn deepest(&self) -> &'a Node<T> {
        // The root is always present, so `path` is never empty.
        self.path[self.path.len() - 1]
    }

    pub fn deepest_depth(&self) -> usize {
        self.path.len() - 1
    }
}

/// A map from domain names to values.
#[derive(Debug, Clone)]
pub struct DomainTree<T> {
    root: Node<T>,
    len: usize,
}

impl<T> Default for DomainTree<T> {
    fn default() -> Self {
        DomainTree {
            root: Node::default(),
            len: 0,
        }
    }
}

fn lower(label: &[u8]) -> Box<[u8]> {
    label.iter().map(u8::to_ascii_lowercase).collect()
}

/// Labels of `name` from the root down.
/// The name's labels from the root down; on the stack for names of up to 9 labels.
fn root_first(name: &Name) -> smallvec::SmallVec<[&[u8]; 9]> {
    let mut labels: smallvec::SmallVec<[&[u8]; 9]> = name.labels().collect();
    labels.reverse();
    labels
}

impl<T> DomainTree<T> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of names holding a value.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn root(&self) -> &Node<T> {
        &self.root
    }

    /// The node for `name`, including empty non-terminals.
    pub fn node(&self, name: &Name) -> Option<&Node<T>> {
        let mut cur = &self.root;
        for label in root_first(name) {
            cur = cur.child(label)?;
        }
        Some(cur)
    }

    fn node_mut(&mut self, name: &Name) -> Option<&mut Node<T>> {
        let mut cur = &mut self.root;
        for label in root_first(name) {
            cur = cur.children.get_mut(lower(label).as_ref())?;
        }
        Some(cur)
    }

    pub fn get(&self, name: &Name) -> Option<&T> {
        self.node(name)?.value.as_ref()
    }

    pub fn get_mut(&mut self, name: &Name) -> Option<&mut T> {
        self.node_mut(name)?.value.as_mut()
    }

    pub fn contains(&self, name: &Name) -> bool {
        self.get(name).is_some()
    }

    /// Returns the value for `name`, inserting `f()` first if there is none.
    pub fn get_or_insert_with(&mut self, name: &Name, f: impl FnOnce() -> T) -> &mut T {
        let mut cur = &mut self.root;
        for label in root_first(name) {
            cur = cur.children.entry(lower(label)).or_default();
        }
        if cur.value.is_none() {
            self.len += 1;
        }
        cur.value.get_or_insert_with(f)
    }

    /// Sets the value for `name`, returning the previous one.
    pub fn insert(&mut self, name: &Name, value: T) -> Option<T> {
        let mut cur = &mut self.root;
        for label in root_first(name) {
            cur = cur.children.entry(lower(label)).or_default();
        }
        let old = cur.value.replace(value);
        if old.is_none() {
            self.len += 1;
        }
        old
    }

    /// Removes the value for `name` and prunes branches left empty.
    pub fn remove(&mut self, name: &Name) -> Option<T> {
        let labels: Vec<Box<[u8]>> = root_first(name).into_iter().map(lower).collect();
        let old = Self::remove_at(&mut self.root, &labels)?;
        self.len -= 1;
        Some(old)
    }

    fn remove_at(node: &mut Node<T>, labels: &[Box<[u8]>]) -> Option<T> {
        let Some((first, rest)) = labels.split_first() else {
            return node.value.take();
        };
        let child = node.children.get_mut(first)?;
        let old = Self::remove_at(child, rest)?;
        if child.is_empty() {
            node.children.remove(first);
        }
        Some(old)
    }

    /// Walks `name` from the root as far as existing nodes go.
    pub fn walk(&self, name: &Name) -> Walk<'_, T> {
        let labels = root_first(name);
        let mut path = smallvec::SmallVec::with_capacity(labels.len() + 1);
        let mut cur = &self.root;
        path.push(cur);
        for label in &labels {
            match cur.child(label) {
                Some(c) => {
                    cur = c;
                    path.push(cur);
                }
                None => break,
            }
        }
        Walk {
            path,
            target_depth: labels.len(),
        }
    }

    /// All values in canonical name order.
    pub fn iter(&self) -> impl Iterator<Item = (Name, &T)> {
        Iter::new(&self.root, Name::root())
    }

    /// Values at and below `name`, in canonical order.
    pub fn iter_subtree(&self, name: &Name) -> impl Iterator<Item = (Name, &T)> {
        let start = self.node(name).map(|n| (n, name.to_lowercase()));
        start
            .into_iter()
            .flat_map(|(node, name)| Iter::new(node, name))
    }

    /// The name just before `name` in canonical order among the tree's nodes (valued or empty
    /// non-terminals), whether or not `name` itself is in the tree. `None` for the root.
    pub fn prev_in_order(&self, name: &Name) -> Option<Name> {
        let parent = name.parent()?;
        let label = lower(name.labels().next()?);
        let Some(pnode) = self.node(&parent) else {
            return Some(parent);
        };
        let Some((k, mut node)) = pnode.children.range(..label).next_back() else {
            return Some(parent);
        };
        // The last descendant of the previous sibling comes right before `name`.
        let mut out = parent.prepend(k).ok()?;
        while let Some((k, child)) = node.children.iter().next_back() {
            out = out.prepend(k).ok()?;
            node = child;
        }
        Some(out)
    }

    /// The child labels of `parent` before `label` (all of them for `None`), last first.
    pub fn child_labels_rev<'a>(
        &'a self,
        parent: &Name,
        before: Option<&[u8]>,
    ) -> Box<dyn Iterator<Item = &'a [u8]> + 'a> {
        let Some(node) = self.node(parent) else {
            return Box::new(std::iter::empty());
        };
        match before {
            Some(b) => {
                let bound: Box<[u8]> = lower(b);
                Box::new(node.children.range(..bound).rev().map(|(k, _)| k.as_ref()))
            }
            None => Box::new(node.children.keys().rev().map(|k| k.as_ref())),
        }
    }

    /// Lists the immediate child labels of `name` that have a value or are empty non-terminals.
    pub fn list_subdomains(&self, name: &Name) -> Vec<Vec<u8>> {
        self.node(name)
            .map(|n| n.children.keys().map(|k| k.to_vec()).collect())
            .unwrap_or_default()
    }
}

/// Pre-order iterator over a subtree.
struct Iter<'a, T> {
    stack: Vec<(Name, &'a Node<T>)>,
}

impl<'a, T> Iter<'a, T> {
    fn new(node: &'a Node<T>, name: Name) -> Self {
        Iter {
            stack: vec![(name, node)],
        }
    }
}

impl<'a, T> Iterator for Iter<'a, T> {
    type Item = (Name, &'a T);

    fn next(&mut self) -> Option<Self::Item> {
        while let Some((name, node)) = self.stack.pop() {
            for (label, child) in node.children.iter().rev() {
                // Labels came from valid names, so prepending cannot exceed the limits.
                if let Ok(child_name) = name.prepend(label) {
                    self.stack.push((child_name, child));
                }
            }
            if let Some(v) = &node.value {
                return Some((name, v));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    #[test]
    fn insert_get_remove_prunes() {
        let mut t = DomainTree::new();
        assert_eq!(t.insert(&n("www.Example.com."), 1), None);
        assert_eq!(t.insert(&n("example.com."), 2), None);
        assert_eq!(t.insert(&n("WWW.example.COM."), 3), Some(1));
        assert_eq!(t.len(), 2);
        assert_eq!(t.get(&n("www.example.com.")), Some(&3));
        assert!(t.node(&n("com.")).is_some_and(|n| n.value().is_none()));
        assert_eq!(t.remove(&n("example.com.")), Some(2));
        assert!(t.node(&n("example.com.")).is_some(), "still an ENT");
        assert_eq!(t.remove(&n("www.example.com.")), Some(3));
        assert!(t.node(&n("com.")).is_none(), "branch pruned");
        assert!(t.is_empty());
        assert_eq!(t.remove(&n("www.example.com.")), None);
    }

    #[test]
    fn previous_in_canonical_order() {
        let mut t = DomainTree::new();
        for name in [
            "example.",
            "a.example.",
            "z.a.example.",
            "b.example.",
            "x.y.b.example.",
        ] {
            t.insert(&n(name), ());
        }
        let prev = |s: &str| t.prev_in_order(&n(s)).map(|p| p.to_string());
        assert_eq!(prev("b.example."), Some("z.a.example.".into()));
        assert_eq!(prev("a.example."), Some("example.".into()));
        assert_eq!(
            prev("ab.example."),
            Some("z.a.example.".into()),
            "not in the tree"
        );
        assert_eq!(prev("c.example."), Some("x.y.b.example.".into()));
        assert_eq!(
            prev("x.y.b.example."),
            Some("y.b.example.".into()),
            "an ENT"
        );
        assert_eq!(prev("example."), Some(".".into()));
        assert_eq!(prev("."), None);
        let labels: Vec<&[u8]> = t.child_labels_rev(&n("example."), Some(b"B")).collect();
        assert_eq!(labels, [b"a".as_slice()]);
        let labels: Vec<&[u8]> = t.child_labels_rev(&n("example."), None).collect();
        assert_eq!(labels, [b"b".as_slice(), b"a".as_slice()]);
    }

    #[test]
    fn root_value() {
        let mut t = DomainTree::new();
        *t.get_or_insert_with(&Name::root(), || 0) += 5;
        assert_eq!(t.get(&Name::root()), Some(&5));
        assert_eq!(t.iter().count(), 1);
    }

    #[test]
    fn walk_stops_at_closest_encloser() {
        let mut t = DomainTree::new();
        t.insert(&n("a.b.example."), ());
        let w = t.walk(&n("x.b.example."));
        assert!(!w.reached());
        assert_eq!(w.deepest_depth(), 2);
        assert!(w.deepest().child(b"a").is_some());
        let w = t.walk(&n("B.example."));
        assert!(w.reached());
    }

    #[test]
    fn canonical_iteration_order() {
        // RFC 4034 section 6.1 example ordering.
        let names = [
            "example.",
            "a.example.",
            "yljkjljk.a.example.",
            "Z.a.example.",
            "zABC.a.EXAMPLE.",
            "z.example.",
            "\\001.z.example.",
            "*.z.example.",
            "\\200.z.example.",
        ];
        let mut t = DomainTree::new();
        for (i, s) in names.iter().enumerate().rev() {
            t.insert(&n(s), i);
        }
        let got: Vec<usize> = t.iter().map(|(_, v)| *v).collect();
        assert_eq!(got, (0..names.len()).collect::<Vec<_>>());
        let sub: Vec<String> = t
            .iter_subtree(&n("A.example."))
            .map(|(k, _)| k.to_string())
            .collect();
        assert_eq!(
            sub,
            [
                "a.example.",
                "yljkjljk.a.example.",
                "z.a.example.",
                "zabc.a.example."
            ]
        );
        assert_eq!(
            t.list_subdomains(&n("example.")),
            vec![b"a".to_vec(), b"z".to_vec()]
        );
    }
}
