// The opening scene: a circle draws itself around HB, HB becomes a plus, the plus burns away, and the
// view flies through the hole into the page. The fire only starts once the page behind it is ready.
(() => {
  const root = document.getElementById('intro');
  if (!root) return;
  const skipBtn = root.querySelector('button'), svg = root.querySelector('svg'), canvas = root.querySelector('canvas');
  const page = () => document.querySelectorAll('.top, main, .foot');
  let over = false, gl = null;

  function finish() {
    if (over) return;
    over = true;
    page().forEach((e) => { e.inert = false; e.style.removeProperty('transform'); e.style.removeProperty('transform-origin'); e.style.removeProperty('will-change'); });
    removeEventListener('keydown', onKey);
    removeEventListener('resize', resize);
    root.remove();
    if (gl) { const x = gl.getExtension('WEBGL_lose_context'); if (x) x.loseContext(); } // give the memory back
  }
  function fadeOut() {
    root.classList.add('leaving');
    setTimeout(finish, 380);
  }
  function onKey(e) { if (!['Shift', 'Control', 'Alt', 'Meta'].includes(e.key)) fadeOut(); }

  // Everything the first screen needs: styles, scripts, fonts, and the visitor's saved projects.
  let ready = false;
  const loaded = document.readyState === 'complete' ? Promise.resolve() : new Promise((r) => addEventListener('load', r, { once: true }));
  loaded.then(() => Promise.all([document.fonts.ready, window.helperbotReady])).catch(() => {}).then(() => { ready = true; });

  const VERT = 'attribute vec2 a;void main(){gl_Position=vec4(a,0.,1.);}';
  const FRAG = `
precision highp float;
uniform vec2 res; uniform float day,R,time,circle,globe,outline,fill,glow,shine,zoom,burn,heat;
float hash(vec2 p){vec3 q=fract(vec3(p.xyx)*.1031);q+=dot(q,q.yzx+33.33);return fract((q.x+q.y)*q.z);}
float noise(vec2 p){vec2 i=floor(p),f=fract(p);f=f*f*(3.-2.*f);
  return mix(mix(hash(i),hash(i+vec2(1,0)),f.x),mix(hash(i+vec2(0,1)),hash(i+vec2(1,1)),f.x),f.y);}
float fbm(vec2 p){float s=0.,a=.5;for(int i=0;i<4;i++){s+=a*noise(p);p=mat2(1.6,1.2,-1.2,1.6)*p+7.3;a*=.5;}return s;}
float box(vec2 p,vec2 b){vec2 d=abs(p)-b;return length(max(d,0.))+min(max(d.x,d.y),0.);}
float plus(vec2 p){return min(box(p,vec2(.56,.185)),box(p,vec2(.185,.56)))-.025;}
// When each point of the sheet burns: a big hole in the middle and smaller ones that join it.
float field(vec2 p){
  float d=length(p)*.95;
  d=min(d,length(p-vec2(.40,.09))*1.25+.30);
  d=min(d,length(p-vec2(-.10,-.43))*1.3+.40);
  d=min(d,length(p-vec2(-.46,.05))*1.2+.50);
  d=min(d,length(p-vec2(.07,.47))*1.3+.46);
  return d+(fbm(p*3.1+4.)-.47)*.62+(fbm(p*13.)-.47)*.13+(noise(p*46.)-.5)*.018;
}
// Light on black adds up. On white paper the same strokes are laid down as ink instead.
void lay(inout vec3 c,vec3 l){
  float m=max(l.r,max(l.g,l.b));
  c=day>.5?mix(c,l/max(m,.0001)*vec3(.97,.90,.80),min(m,1.)):c+l;
}
void main(){
  vec2 q=(gl_FragCoord.xy-.5*res)/R, p=q/zoom;
  float px=1./R, ppx=px/zoom, r=length(p);

  // the sheet: warm black, or white paper, with a faint grid
  vec3 col=vec3(.052,.036,.027)+vec3(.030,.014,.004)*exp(-r*r*.55);
  vec2 g=abs(fract(p*1.5+.5)-.5)/1.5;
  float ruled=(1.-smoothstep(0.,ppx*1.3,min(g.x,g.y)))*exp(-r*.35);
  if(day>.5)col=vec3(1.,.998,.995)-vec3(0.,.022,.050)*exp(-r*r*.55)-vec3(.055,.070,.085)*ruled;
  else col+=vec3(.075,.050,.034)*ruled;

  // the sphere, turning
  if(r<1.&&globe>0.){
    vec3 n=vec3(p,sqrt(max(0.,1.-r*r)));
    float t=.38,z=n.z;n=vec3(n.x*cos(t)-n.y*sin(t),n.x*sin(t)+n.y*cos(t),n.z);
    t=.42;n=vec3(n.x,n.y*cos(t)-n.z*sin(t),n.y*sin(t)+n.z*cos(t));
    float lon=atan(n.x,n.z)+time*.55,lat=asin(clamp(n.y,-1.,1.));
    float a=abs(fract(lon*12./6.28318)-.5)*6.28318/12.*max(cos(lat),.06),b=abs(fract(lat*12./6.28318)-.5)*6.28318/12.;
    float w=ppx*1.1/max(z,.12);
    float ln=max(1.-smoothstep(0.,w*1.6,.2618*max(cos(lat),.06)-a),1.-smoothstep(0.,w*1.6,.2618-b));
    float dots=(1.-smoothstep(.018,.03,length(vec2(.2618*max(cos(lat),.06)-a,.2618-b))))*step(.45,hash(floor(vec2(lon*12./6.28318+.5,lat*12./6.28318+.5))));
    lay(col,globe*(vec3(.93,.42,.12)*(ln*(day>.5?.42:.24)*smoothstep(0.,.5,z)+dots*.75*z)+vec3(.55,.20,.04)*pow(1.-z,3.)*.42));
  }

  // the circle, drawn clockwise from the top with a bright tip
  float ang=fract(atan(p.x,p.y)/6.28318+1.);
  float on=smoothstep(circle+.002,circle-.002,ang)*step(.0001,circle), ring=abs(r-1.);
  float ta=circle*6.28318,tip=length(p-vec2(sin(ta),cos(ta)));
  float near=mix(min(tip,length(p-vec2(0.,1.))),ring,step(ang,circle)); // distance to the part drawn so far
  lay(col,vec3(1.,.47,.13)*step(.0001,circle)*(on*(1.-smoothstep(.009,.009+ppx*1.6,ring))+.30*exp(-near*22.)));
  lay(col,(day>.5?vec3(1.,.55,.14):vec3(1.,.72,.38))*step(.001,circle)*step(circle,.999)*(exp(-tip*30.)*1.4+exp(-tip*8.)*.28));

  // the plus: its outline is drawn, it fills from the middle, then it glows and a light runs across it
  float s=plus(p);
  float pa=smoothstep(outline*1.02+.01,outline*1.02-.01,ang)*step(.001,outline);
  lay(col,vec3(1.,.50,.16)*pa*(1.-smoothstep(.008,.008+ppx*1.6,abs(s))));
  float inside=(1.-smoothstep(-ppx,ppx,s))*smoothstep(fill*.95,fill*.95-.12,max(abs(p.x),abs(p.y)))*step(.001,fill);
  vec3 body=mix(vec3(.80,.29,.04),vec3(1.,.50,.14),smoothstep(-.6,.6,p.y+p.x*.35))+.05*(fbm(p*22.)-.5);
  col=mix(col,body,inside);
  float sd=max(s,0.);
  lay(col,glow*vec3(1.,.43,.10)*(exp(-sd*9.)*.55+exp(-sd*2.6)*.26)*(1.-inside));
  col+=glow*inside*vec3(1.,.62,.28)*.30*exp(-r*2.2);
  float sh=p.x*.8+p.y*.6-shine;
  col+=inside*vec3(1.,.92,.74)*(exp(-sh*sh*110.)*.85+exp(-sh*sh*14.)*.22);

  float alpha=1.;
  if(burn>-1.){
    float w=1./pow(zoom,.62), e=field(p)-burn, m=max(e,0.);
    // scorched brown, then charcoal, creeping ahead of the edge
    vec3 lit=col;
    float ch=fbm(p*9.+2.);
    col=mix(col,col*vec3(.40,.25,.16)+vec3(.030,.014,.004),smoothstep(.40*w,.10*w,e+(ch-.5)*.12*w));
    col=mix(col,vec3(.018,.012,.010)+.030*ch,smoothstep(.17*w,.055*w,e+(ch-.5)*.10*w));
    // fire in patches, licking upwards; elsewhere only a glowing thread
    float patchy=smoothstep(.40,.66,fbm(p*2.3*vec2(1.,.8)+vec2(3.,-time*.42)));
    float lick=fbm(vec2(p.x*9.,p.y*6.-time*2.3));
    float reach=(.035+.155*lick*patchy)*w;
    float fl=patchy*smoothstep(reach,reach*.12,m)*(.45+.95*lick)*heat;
    col=mix(col,vec3(1.,.30,.03),clamp(fl*1.25,0.,1.));
    col=mix(col,vec3(1.,.66,.16),smoothstep(.42,.85,fl));
    col=mix(col,vec3(1.,.95,.72),smoothstep(.80,1.12,fl));
    float flick=.55+.45*noise(vec2(time*7.,p.x*8.+p.y*5.));
    col+=heat*vec3(1.,.36,.05)*exp(-m/(.011*w))*flick*.95;
    lay(col,heat*vec3(1.,.35,.06)*exp(-m/(.34*w))*.20*(.6+.7*patchy));
    // a black crust right at the hole
    col=mix(col,vec3(.02,.012,.009),(1.-smoothstep(.004*w,.016*w,m))*(1.-.75*patchy*heat));
    alpha=smoothstep(-ppx*1.2,ppx*1.2,e);
    // brown smoke and firelight falling through the hole onto the page
    float haze=(1.-alpha)*exp(min(e,0.)/(.085*w))*.62;
    vec3 hz=mix(vec3(.20,.11,.06),vec3(1.,.45,.10),patchy*heat*.75);
    col=col*alpha+hz*haze; alpha+=haze;
    // sparks and flakes of ash rising off the edge
    for(int k=0;k<3;k++){
      float f=float(k),sc=5.+f*3.;
      vec2 u=q*sc;u.y-=time*(3.2+f*1.5);u.x+=sin(time*1.7+u.y*.7+f)*.35;
      vec2 id=floor(u);float h=hash(id+f*17.);
      vec2 c=fract(u)-.5-(vec2(hash(id+3.),hash(id+9.))-.5)*.6;
      float live=step(.80,h)*smoothstep(1.1,.05,abs(e)/w)*heat*(.5+.5*sin(time*13.*h+h*40.));
      float dt=exp(-dot(c,c)*(230.+120.*f))*live;
      if(day>.5)col=mix(col,vec3(.98,.40,.05),min(1.,dt*1.5));else col+=vec3(1.,.58,.20)*dt*1.5;
      alpha=max(alpha,min(1.,dt*1.3));
    }
  }
  if(day<.5)col=col/(1.+.16*col)*1.10;
  gl_FragColor=vec4(min(col,vec3(alpha)),alpha);
}`;

  const U = {};
  let scale = 1, W = 0, H = 0, unit = 0;
  function resize() {
    const w = innerWidth, h = innerHeight;
    unit = Math.min(w, h) * 0.29;
    root.style.setProperty('--r', unit + 'px');
    // No more than about two million pixels, however large or sharp the screen is.
    const d = Math.min(devicePixelRatio || 1, 1.75, Math.sqrt(2.1e6 / (w * h))) * scale;
    W = canvas.width = Math.round(w * d);
    H = canvas.height = Math.round(h * d);
    if (gl) { gl.viewport(0, 0, W, H); gl.uniform2f(U.res, W, H); gl.uniform1f(U.R, unit * d); }
  }
  function setup() {
    gl = canvas.getContext('webgl', { alpha: true, premultipliedAlpha: true, antialias: false, depth: false, powerPreference: 'high-performance' });
    if (!gl) return false;
    const prog = gl.createProgram();
    for (const [type, src] of [[gl.VERTEX_SHADER, VERT], [gl.FRAGMENT_SHADER, FRAG]]) {
      const s = gl.createShader(type);
      gl.shaderSource(s, src);
      gl.compileShader(s);
      gl.attachShader(prog, s);
    }
    gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) { gl = null; return false; }
    gl.useProgram(prog);
    gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
    gl.enableVertexAttribArray(0);
    gl.bindAttribLocation(prog, 0, 'a');
    gl.vertexAttribPointer(gl.getAttribLocation(prog, 'a'), 2, gl.FLOAT, false, 0, 0);
    for (const n of ['res', 'R', 'time', 'circle', 'globe', 'outline', 'fill', 'glow', 'shine', 'zoom', 'burn', 'heat', 'day']) U[n] = gl.getUniformLocation(prog, n);
    gl.uniform1f(U.day, document.documentElement.dataset.theme === 'paper' ? 1 : 0);
    canvas.addEventListener('webglcontextlost', () => { if (!over) fadeOut(); });
    return true;
  }

  const clamp = (x) => Math.min(1, Math.max(0, x));
  const span = (t, a, b) => clamp((t - a) / (b - a));
  const smooth = (x) => x * x * (3 - 2 * x);
  const out = (x) => 1 - Math.pow(1 - x, 3);
  const strokes = [...svg.querySelectorAll('path')];

  const FORMED = 4.3, FIRE = 3.6, LONGEST = 12; // seconds: plus complete, burning, never wait longer than this
  let t = 0, last = 0, fireAt = 0, slow = 0, frames = 0;

  function frame(now) {
    if (over) return;
    // A long pause (a busy page, a hidden tab) holds the scene instead of skipping part of it.
    const dt = last ? (now - last) / 1000 : 0;
    last = now;
    t += Math.min(dt, 0.05);
    if (++frames > 8 && frames < 90) {
      slow += dt > 0.026 && dt < 0.4 ? 1 : 0;
      if (slow > 14 && scale > 0.4) { scale *= 0.7; slow = 0; resize(); }
    }
    if (!fireAt && t >= FORMED && (ready || t >= LONGEST)) { fireAt = t; root.classList.add('burning'); }

    // HB is written while the circle is drawn, then gives way to the plus
    strokes.forEach((s, i) => { const k = smooth(span(t, 0.35 + i * 0.22, 1.05 + i * 0.28)); s.style.strokeDashoffset = 1 - k; s.style.opacity = k > 0.004 ? 1 : 0; });
    const hb = smooth(span(t, 2.15, 2.95));
    svg.style.opacity = 1 - hb;
    svg.style.transform = `translate(-50%,-50%) scale(${1 + hb * 0.12})`;

    const b = fireAt ? clamp((t - fireAt) / FIRE) : 0, waiting = Math.max(0, t - FORMED);
    const zoom = Math.exp(1.9 * Math.pow(smooth(span(b, 0.04, 1)), 1.1));
    gl.uniform1f(U.time, t);
    gl.uniform1f(U.circle, smooth(span(t, 0.2, 1.75)));
    gl.uniform1f(U.globe, smooth(span(t, 0.9, 2.2)));
    gl.uniform1f(U.outline, smooth(span(t, 2.05, 3.05)));
    gl.uniform1f(U.fill, out(span(t, 2.8, 3.5)));
    gl.uniform1f(U.glow, smooth(span(t, 3.2, 3.8)) * (1 + 0.22 * Math.sin(waiting * 2.6)));
    const sweep = (t - 3.4) % 2;
    gl.uniform1f(U.shine, t < 3.4 || (fireAt && t - sweep > fireAt) ? -2 : -1.3 + 2.6 * (sweep / 0.9));
    gl.uniform1f(U.zoom, zoom);
    gl.uniform1f(U.burn, fireAt ? -0.24 + 1.02 * Math.pow(b, 1.12) + 0.5 * Math.pow(b, 7) : -9);
    gl.uniform1f(U.heat, smooth(span(b, 0, 0.07)) * (1 - 0.4 * span(b, 0.85, 1)));
    gl.drawArrays(gl.TRIANGLES, 0, 3);

    if (fireAt) {
      // The page comes towards you as you pass through the hole.
      const k = 0.78 + 0.22 * out(span(b, 0.18, 1));
      page().forEach((e) => {
        e.style.willChange = 'transform';
        e.style.transformOrigin = `50% ${innerHeight / 2 - e.offsetTop}px`;
        e.style.transform = `scale(${k})`;
      });
      if (b > 0.85 && root.style.pointerEvents !== 'none') { root.style.pointerEvents = 'none'; page().forEach((e) => { e.inert = false; }); }
      if (b >= 1) return finish();
    }
    requestAnimationFrame(frame);
  }

  const start = () => page().forEach((e) => { if (!over) e.inert = true; });
  try {
    if (document.documentElement.classList.contains('no-intro')) return finish();
    scrollTo(0, 0);
    root.classList.add('playing');
    start();
    document.addEventListener('DOMContentLoaded', start);
    root.style.animation = 'none'; // the stylesheet's own time-out, for when this file never arrives
    skipBtn.addEventListener('click', fadeOut);
    canvas.addEventListener('pointerdown', fadeOut);
    addEventListener('keydown', onKey);
    if (setup()) {
      addEventListener('resize', resize);
      resize();
      requestAnimationFrame(frame);
    } else {
      // No graphics support: HB is drawn, then a plain fade once the page is ready.
      root.classList.add('flat');
      const t0 = Date.now(), wait = () => (ready && Date.now() - t0 > 2400) || Date.now() - t0 > 12000 ? fadeOut() : setTimeout(wait, 100);
      wait();
    }
  } catch (e) {
    console.warn('intro', e);
    finish();
  }
})();
