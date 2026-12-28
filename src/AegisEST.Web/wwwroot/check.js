/*===============================================================================================================
 Name        : check.js
 Version     : 0.1.0-dev
 Author      : GASTIGER Arnaud
 Function    : Recognizes a browser that cannot run the web interface.
 Description : Loaded first. Without it, an old browser would only show the name of the product. It must be
               written in old JavaScript (var, function), or the browsers concerned could not read it.
===============================================================================================================*/

// Shows a message in the place of the interface if the browser is too old.
(function () {
  // Two very small programs, each with one function that needs a feature used by .NET.
  var features = [
    // Exceptions.
    [0, 97, 115, 109, 1, 0, 0, 0, 1, 4, 1, 96, 0, 0, 3, 2, 1, 0, 10, 8, 1, 6, 0, 6, 64, 25, 11, 11],
    // Calculations on several numbers at once (SIMD).
    [0, 97, 115, 109, 1, 0, 0, 0, 1, 5, 1, 96, 0, 1, 123, 3, 2, 1, 0, 10, 10, 1, 8, 0, 65, 0, 253, 15, 253, 98, 11]
  ];

  try {
    for (var i = 0; i < features.length; i++) {
      // Compiled, and not only checked: some versions ignore the rule of the server that allows it.
      new WebAssembly.Module(new Uint8Array(features[i]));
    }
  } catch (e) {
    // start.js reads this mark. The style sheet shows the message.
    document.documentElement.setAttribute('data-browser', 'old');
  }
})();
