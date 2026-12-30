//! The resolver of the tests: a table of questions and answers, and a clock that a test sets. It never waits.

use inkfold_authcheck::{Answer, Clock, Question, Records, Resolver};
use std::collections::HashMap;
use std::future::ready;
use std::pin::pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

/// What the fake says to one question. A question that is not in the table gets "no such name".
#[derive(Clone)]
pub(super) enum Reply {
    Txt(Vec<String>),
    Mx(Vec<&'static str>),
    A(Vec<&'static str>),
    Aaaa(Vec<&'static str>),
    Ptr(Vec<&'static str>),
    /// The issuer critical flag, the tag and the value of each record.
    Caa(Vec<(bool, &'static str, String)>),
    NoData,
    Temporary,
    NoAnswer,
}

#[derive(Default)]
pub(super) struct FakeDns {
    /// The key is the type, a space and the name; for PTR the address.
    zone: HashMap<String, Reply>,
    asked: Mutex<Vec<(String, Duration)>>,
    /// From this many questions on, the clock says this. Before, and when the run begins, it says zero.
    late: Option<(usize, Duration)>,
    began: AtomicBool,
}

impl FakeDns {
    pub(super) fn with(mut self, question: &str, reply: Reply) -> Self {
        self.zone.insert(question.to_owned(), reply);
        self
    }

    pub(super) fn late(mut self, questions: usize, time: Duration) -> Self {
        self.late = Some((questions, time));
        self
    }

    pub(super) fn asked(&self) -> Vec<String> {
        let asked = self.asked.lock().unwrap();
        asked.iter().map(|(question, _)| question.clone()).collect()
    }

    /// The time allowed for each question.
    pub(super) fn limits(&self) -> Vec<Duration> {
        let asked = self.asked.lock().unwrap();
        asked.iter().map(|(_, limit)| *limit).collect()
    }

    fn answer(&self, question: Question<'_>, limit: Duration) -> Answer {
        let question = match question {
            Question::Txt(name) => format!("TXT {name}"),
            Question::Mx(name) => format!("MX {name}"),
            Question::A(name) => format!("A {name}"),
            Question::Aaaa(name) => format!("AAAA {name}"),
            Question::Ptr(address) => format!("PTR {address}"),
            Question::Caa(name) => format!("CAA {name}"),
        };
        let reply = self.zone.get(&question).cloned();
        self.asked.lock().unwrap().push((question, limit));
        let hosts = |names: Vec<&str>| names.into_iter().map(str::to_owned).collect::<Vec<_>>();
        Answer::Records(match reply {
            None => return Answer::NoSuchName,
            Some(Reply::NoData) => return Answer::NoData,
            Some(Reply::Temporary) => return Answer::Temporary,
            Some(Reply::NoAnswer) => return Answer::NoAnswer,
            Some(Reply::Txt(texts)) => {
                Records::Txt(texts.into_iter().map(String::into_bytes).collect())
            }
            Some(Reply::Mx(names)) => {
                Records::Mx(hosts(names).into_iter().map(|host| (10, host)).collect())
            }
            Some(Reply::A(found)) => {
                Records::A(found.into_iter().map(|a| a.parse().unwrap()).collect())
            }
            Some(Reply::Aaaa(found)) => {
                Records::Aaaa(found.into_iter().map(|a| a.parse().unwrap()).collect())
            }
            Some(Reply::Ptr(names)) => Records::Ptr(hosts(names)),
            Some(Reply::Caa(records)) => Records::Caa(
                records
                    .into_iter()
                    .map(|(critical, tag, value)| (critical, tag.to_owned(), value.into_bytes()))
                    .collect(),
            ),
        })
    }
}

impl Resolver for FakeDns {
    fn resolve(
        &self,
        question: Question<'_>,
        limit: Duration,
    ) -> impl Future<Output = Answer> + Send {
        ready(self.answer(question, limit))
    }
}

impl Clock for FakeDns {
    fn now(&self) -> Duration {
        let began = self.began.swap(true, Ordering::Relaxed);
        match self.late {
            Some((questions, time)) if began && self.asked().len() >= questions => time,
            _ => Duration::ZERO,
        }
    }
}

pub(super) fn wait<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the fake resolver never waits"),
    }
}
