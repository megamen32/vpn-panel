  // Which file to offer for this computer. A file is offered with confidence only
  // when it fits; Safari and Firefox do not tell the processor of a Mac.
  function choose(system, architecture, published) {
    const own = published.filter(name => name.startsWith(system + "-")), mac = system === "macos";
    if (!own.length) return { best: "", rest: [], note: "Установщик ещё готовится. Загляните позже." };
    const known = architecture ? system + (architecture === "arm" ? "-arm64" : "-x64") : mac ? "" : system + "-x64";
    const best = own.includes(known) ? known : "", rest = own.filter(name => name !== best);
    const missing = { "macos-x64": "Mac с Intel", "macos-arm64": "Mac с чипом Apple", "windows-x64": "этого компьютера", "windows-arm64": "Windows на ARM" }[known];
    const note = best ? "" : missing ? "Для " + missing + " установщика пока нет."
      : "Какой у вас Mac, видно в меню с яблоком → «Об этом Mac»: там написано «Чип Apple» или «Процессор Intel».";
    return { best, rest, note };
  }
  function withProcessor(next) {
    const data = navigator.userAgentData;
    if (data && data.getHighEntropyValues) data.getHighEntropyValues(["architecture"]).then(facts => next(facts.architecture), () => next(""));
    else next("");
  }
