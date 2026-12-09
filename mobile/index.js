import 'react-native-get-random-values';
import { Buffer } from 'buffer';
globalThis.Buffer = Buffer;
const {registerRootComponent} = require('expo');
registerRootComponent(require('./App').default);

